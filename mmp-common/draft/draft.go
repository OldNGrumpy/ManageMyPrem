// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package draft is the unsigned draft of the mmp-sign round trip (LLD Server 6.1): mmp-admin export writes one,
// mmp-sign review shows it, mmp-sign sign adds signatures to it (with M of N keys the file goes from signer to
// signer) and writes the envelope that mmp-admin import takes.
//
// A draft is a JSON file (not a signed object; LLD Server 6.1 fixes its content, not its form, see the slice-2a build notes):
//
//	{"format": "mmp-draft/v1", "type": "TASK", "ver": 1, "installation_id": "…",
//	 "payload": {…},                      the payload to sign; signed in its JCS form (Common 4.2)
//	 "context": {"policies": [envelope…],  every imported POLICY, oldest first: the chain mmp-sign verifies
//	             "previous": envelope,      the previous signed version, for the diff
//	             "history_risk": "change",  TASK: the highest effective risk of any imported version of the task_id
//	             "items": [envelope…],      CATALOG: the imported items the draft's active list names
//	             "revocations": [envelope…]},  REVOCATION: every stored ordinary revocation from seq 1
//	 "sigs": [sig…]}                      signatures so far, envelope sig objects
//
// Check verifies everything mmp-sign can verify before it signs: the payload's schema and semantic checks, the POLICY
// chain from the configured trust root, the version against the previous one, the signatures already present, the
// effective risk of a TASK, the chain of an ordinary REVOCATION; it returns the rule (who must sign) the server's
// import and every executor apply.
package draft

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"mmp/common/canon"
	"mmp/common/envelope"
	"mmp/common/ids"
	"mmp/common/payload"
	"mmp/common/policy"
	"mmp/common/refusal"
	"mmp/common/revocation"
	"mmp/common/risk"
	"mmp/common/semantic"
	"mmp/common/signer"
)

// Format is the draft format tag.
const Format = "mmp-draft/v1"

// Kinds are the types a draft can carry in slice 2a (CONFIG_ITEM comes with slice 5, checkpoint parts with slice 5).
var Kinds = []string{"POLICY", "BASELINE", "TASK", "CONFIG_ITEM", "CATALOG", "REVOCATION"}

// Draft is an unsigned (or partly signed) object.
type Draft struct {
	Format         string          `json:"format"`
	Type           string          `json:"type"`
	Ver            int64           `json:"ver"`
	InstallationID string          `json:"installation_id"`
	Payload        json.RawMessage `json:"payload"`
	Context        Context         `json:"context"`
	Sigs           []envelope.Sig  `json:"sigs"`
}

// Context is what the signer needs to judge the draft. Everything in it is checked, nothing is trusted.
type Context struct {
	Policies    []json.RawMessage `json:"policies"`
	Previous    json.RawMessage   `json:"previous,omitempty"`
	HistoryRisk string            `json:"history_risk,omitempty"`
	Items       []json.RawMessage `json:"items,omitempty"`
	Revocations []json.RawMessage `json:"revocations,omitempty"`
	Round       *Round            `json:"round,omitempty"`
	// Checkpoint parts (slice 8): the payloads (JCS) of every part of the set in order, and the baseline and source
	// the set is judged by (VerifyCheckpointSet). Each part is its own draft carrying the whole set.
	Set        []json.RawMessage `json:"set,omitempty"`
	Checkpoint *CheckpointSource `json:"checkpoint,omitempty"`
}

// Round ties drafts that must be signed in the same mmp-sign round (N167, decided 21 Nov): a POLICY that
// changes the trust root keys comes with a BASELINE draft (next version, same content), and one that removes a
// catalog signer with a CATALOG draft (next generation, same active list), because a device that installs the new
// POLICY accepts only objects the new keys signed. The companions are judged under the round's POLICY (its payload
// travels with them, identified by its object digest) and are imported right after it.
type Round struct {
	ID           string          `json:"id"`
	Drafts       []string        `json:"drafts"` // e.g. "POLICY 3", "BASELINE 2", "CATALOG 4"
	Reason       string          `json:"reason"`
	Policy       json.RawMessage `json:"policy,omitempty"`        // companions: the round's POLICY payload
	PolicyDigest string          `json:"policy_digest,omitempty"` // companions: its object digest
}

// New builds a draft of typ over p in envelope ver 1 (the signature over the whole object).
func New(typ, installation string, p any, ctx Context) (*Draft, error) {
	return NewVer(typ, installation, 1, p, ctx)
}

// NewVer builds a draft of typ over p in envelope version ver (N362: 2 signs the digest form, envelope.SigInput).
func NewVer(typ, installation string, ver int64, p any, ctx Context) (*Draft, error) {
	b, err := canon.Marshal(p)
	if err != nil {
		return nil, err
	}
	if ctx.Policies == nil {
		ctx.Policies = []json.RawMessage{}
	}
	return &Draft{Format: Format, Type: typ, Ver: ver, InstallationID: installation, Payload: b, Context: ctx, Sigs: []envelope.Sig{}}, nil
}

// Load reads a draft file.
func Load(path string) (*Draft, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// Parse decodes a draft (unknown members refused).
func Parse(b []byte) (*Draft, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var d Draft
	if err := dec.Decode(&d); err != nil {
		return nil, fmt.Errorf("draft: %w", err)
	}
	if d.Format != Format {
		return nil, fmt.Errorf("draft: format %q, want %q", d.Format, Format)
	}
	if d.Sigs == nil {
		d.Sigs = []envelope.Sig{}
	}
	return &d, nil
}

// Save writes the draft through a temporary file and a rename, so a crash never leaves half a file.
func (d *Draft) Save(path string) error {
	b, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomic(path, append(b, '\n'), 0o644)
}

// WriteFileAtomic writes b to path through a temporary file in the same directory and a rename.
func WriteFileAtomic(path string, b []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-"+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// PayloadBytes is the payload in JCS form, the bytes that are signed.
func (d *Draft) PayloadBytes() ([]byte, error) {
	v, err := canon.Parse(d.Payload)
	if err != nil {
		return nil, fmt.Errorf("draft payload: %w", err)
	}
	return canon.Canonical(v)
}

// Envelope is the envelope with the signatures so far.
func (d *Draft) Envelope() (*envelope.Envelope, error) {
	p, err := d.PayloadBytes()
	if err != nil {
		return nil, err
	}
	sigs := append([]envelope.Sig{}, d.Sigs...)
	return &envelope.Envelope{Type: d.Type, Ver: d.Ver, InstallationID: d.InstallationID, Payload: envelope.B64.EncodeToString(p), Sigs: sigs}, nil
}

// EnvelopeJSON is the canonical envelope, as mmp-admin import takes it.
func (d *Draft) EnvelopeJSON() ([]byte, error) {
	e, err := d.Envelope()
	if err != nil {
		return nil, err
	}
	return e.JSON()
}

// Digest is the object digest (Common 4.2), known before anyone signs.
func (d *Draft) Digest() (string, error) {
	p, err := d.PayloadBytes()
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(envelope.ObjectBytes(d.Type, d.Ver, d.InstallationID, p))
	return ids.FormatDigest(h[:]), nil
}

// Quorum is a set of keys and how many distinct ones must sign.
type Quorum struct {
	Name      string
	Keys      map[string]envelope.Key
	Threshold int
}

// Rule is who must sign: every quorum in AllOf, or else the quorum Or (the trust root for a revocation).
type Rule struct {
	AllOf []Quorum
	Or    *Quorum
}

func (r Rule) quorums() []Quorum {
	q := append([]Quorum{}, r.AllOf...)
	if r.Or != nil {
		q = append(q, *r.Or)
	}
	return q
}

// Keys is every key that counts somewhere in the rule.
func (r Rule) Keys() map[string]envelope.Key {
	out := map[string]envelope.Key{}
	for _, q := range r.quorums() {
		for id, k := range q.Keys {
			out[id] = k
		}
	}
	return out
}

// Counts reports whether a signature by key id counts for the rule.
func (r Rule) Counts(id string) bool { _, ok := r.Keys()[id]; return ok }

func (q Quorum) have(valid []string) int {
	n := 0
	for _, id := range valid {
		if _, ok := q.Keys[id]; ok {
			n++
		}
	}
	return n
}

// Met reports whether the valid signatures (distinct key IDs) satisfy the rule.
func (r Rule) Met(valid []string) bool {
	all := len(r.AllOf) > 0
	for _, q := range r.AllOf {
		if q.have(valid) < q.Threshold {
			all = false
		}
	}
	return all || r.Or != nil && r.Or.have(valid) >= r.Or.Threshold
}

// Status is a one-line-per-quorum summary.
func (r Rule) Status(valid []string) string {
	var lines []string
	for i, q := range r.quorums() {
		pre := ""
		if r.Or != nil && i == len(r.quorums())-1 {
			pre = "or "
		}
		lines = append(lines, fmt.Sprintf("  %s%s: %d of %d", pre, q.Name, q.have(valid), q.Threshold))
	}
	state := "INCOMPLETE"
	if r.Met(valid) {
		state = "complete: the server's import and the executors accept these signatures"
	}
	return strings.Join(lines, "\n") + "\n  => " + state
}

// Item is an imported catalog item a CATALOG draft names.
type Item struct {
	Digest string
	Task   payload.Task
	Config *payload.ConfigItem // a CONFIG_ITEM in the context (Task is then empty)
}

// Checked is a draft that passed Check.
type Checked struct {
	Draft     *Draft
	Digest    string
	Chain     []*payload.Policy // verified POLICY chain, oldest first
	Current   *payload.Policy   // the policy the object is judged by; nil for the first POLICY
	Pinned    bool              // the chain was verified from configured trust root key IDs
	Bootstrap bool              // unconfigured signer, first POLICY vouching for itself (N158)
	Rule      Rule
	Valid     []string // key IDs whose signatures verify
	Warnings  []string

	Policy     *payload.Policy
	Pending    *payload.Policy // companions of a round: the round's POLICY, which they are judged under (N167)
	Baseline   *payload.Baseline
	Task       *payload.Task
	Catalog    *payload.Catalog
	Revocation *payload.Revocation
	Config     *payload.ConfigItem

	PreviousPayload []byte     // JCS payload of context.previous, if any
	Effective       risk.Level // TASK
	Items           map[string]Item
	History         []revocation.Ordinary // REVOCATION
	CheckpointTail  revocation.Result     // checkpoint part: VerifySource's result (tail; declared items of a recovery set)
}

// Error is a refusal of the draft.
type Error struct {
	Code refusal.Code
	Msg  string
}

func (e *Error) Error() string {
	if e.Code == "" {
		return "draft refused: " + e.Msg
	}
	return fmt.Sprintf("draft refused: %s: %s", e.Code, e.Msg)
}

func fail(code refusal.Code, f string, a ...any) error { return &Error{code, fmt.Sprintf(f, a...)} }

// ErrNotConfigured: the signer has no trust root key IDs (mmp-sign init) and the draft isn't the bootstrap POLICY.
var ErrNotConfigured = errors.New("mmp-sign is not configured with the installation's trust root (run mmp-sign init); " +
	"only the first POLICY of a new installation (policy_version 1, no POLICY chain) can be signed without it")

// Check verifies the draft for installation (empty: take the draft's) with the trust root key IDs the signer is
// configured with (pins). Without pins only the bootstrap POLICY is accepted (N158, decided 21 Nov): the
// first POLICY of a new installation, policy_version 1 with an empty chain, which vouches for its own trust root
// (the review says so). Everything else is refused with ErrNotConfigured.
func Check(d *Draft, installation string, pins []string) (*Checked, error) {
	if !slices.Contains(Kinds, d.Type) {
		return nil, fail(refusal.Envelope, "type %s can't be drafted", d.Type)
	}
	if d.Ver != 1 && d.Ver != 2 {
		return nil, fail(refusal.Envelope, "ver %d unsupported", d.Ver)
	}
	if installation != "" && d.InstallationID != installation {
		return nil, fail(refusal.Envelope, "installation %s, this signer is configured for %s", d.InstallationID, installation)
	}
	pb, err := d.PayloadBytes()
	if err != nil {
		return nil, fail(refusal.NonCanonical, "%v", err)
	}
	if code, path, err := semantic.Validate(d.Type, pb); code != refusal.OK {
		return nil, fail(code, "%v (at %q)", err, path)
	}
	c := &Checked{Draft: d, Items: map[string]Item{}}
	if len(pins) == 0 {
		var v struct {
			PolicyVersion int64 `json:"policy_version"`
		}
		json.Unmarshal(pb, &v)
		if d.Type != "POLICY" || len(d.Context.Policies) != 0 || v.PolicyVersion != 1 {
			return nil, fmt.Errorf("draft refused: %w", ErrNotConfigured)
		}
		c.Bootstrap = true
		c.Warnings = append(c.Warnings, "BOOTSTRAP: mmp-sign is not configured, so this first POLICY vouches for its own trust root. "+
			"Check its root key IDs against your key files, then run mmp-sign init with them before signing anything else")
	}
	if c.Digest, err = d.Digest(); err != nil {
		return nil, err
	}
	if err := c.chain(pins); err != nil {
		return nil, err
	}
	if d.Type != "POLICY" && c.Current == nil {
		return nil, fail(refusal.SigThreshold, "the draft carries no POLICY chain; import a POLICY first")
	}
	if err := c.round(); err != nil {
		return nil, err
	}
	switch d.Type {
	case "POLICY":
		err = c.policy(pb, pins)
	case "BASELINE":
		err = c.baseline(pb)
	case "TASK":
		err = c.task(pb)
	case "CONFIG_ITEM":
		err = c.configItem(pb)
	case "CATALOG":
		err = c.catalog(pb)
	case "REVOCATION":
		err = c.revocation(pb)
	}
	if err != nil {
		return nil, err
	}
	return c, c.verifySigs()
}

func (c *Checked) chain(pins []string) error {
	inst := c.Draft.InstallationID
	var cur *payload.Policy
	for i, raw := range c.Draft.Context.Policies {
		var v *policy.Verified
		var code refusal.Code
		var err error
		if i == 0 {
			p := pins
			v, code, err = policy.VerifyFirst(raw, inst, p)
		} else {
			v, code, err = policy.VerifyNext(cur, raw, inst)
		}
		if code != refusal.OK {
			return fail(code, "context POLICY chain, entry %d: %v", i+1, err)
		}
		cur = v.Policy
		c.Chain = append(c.Chain, cur)
	}
	c.Current = cur
	c.Pinned = len(pins) > 0
	return nil
}

// round checks a companion's round POLICY: schema and semantic checks, the version after the current one, and its
// digest; the companion is then judged under it (its keys must sign, as devices that install it require).
func (c *Checked) round() error {
	r := c.Draft.Context.Round
	if r == nil || len(r.Policy) == 0 {
		return nil
	}
	if c.Draft.Type != "BASELINE" && c.Draft.Type != "CATALOG" && c.Draft.Type != "REVOCATION" {
		return fail(refusal.Envelope, "only BASELINE, CATALOG and checkpoint drafts are judged under a round's POLICY")
	}
	pd := &Draft{Format: Format, Type: "POLICY", Ver: c.Draft.Ver, InstallationID: c.Draft.InstallationID, Payload: r.Policy} // one ver per round (N362)
	pb, err := pd.PayloadBytes()
	if err != nil {
		return fail(refusal.NonCanonical, "round POLICY: %v", err)
	}
	if code, path, err := semantic.Validate("POLICY", pb); code != refusal.OK {
		return fail(code, "round POLICY: %v (at %q)", err, path)
	}
	dg, _ := pd.Digest()
	if dg != r.PolicyDigest {
		return fail(refusal.Envelope, "round POLICY digest %s, the draft says %s", dg, r.PolicyDigest)
	}
	var p payload.Policy
	if err := decode(pb, &p); err != nil {
		return err
	}
	if p.PolicyVersion != c.Current.PolicyVersion+1 {
		return fail(refusal.VersionRollback, "round POLICY version %d, the chain ends at %d", p.PolicyVersion, c.Current.PolicyVersion)
	}
	c.Pending = &p
	c.Warnings = append(c.Warnings, fmt.Sprintf("judged under the round's POLICY %d (%s), not yet imported: import that POLICY first, then this %s",
		p.PolicyVersion, dg, c.Draft.Type))
	return nil
}

// governing is the policy a BASELINE or CATALOG is signed for: the round's POLICY, or the current one.
func (c *Checked) governing() *payload.Policy {
	if c.Pending != nil {
		return c.Pending
	}
	return c.Current
}

func decode(pb []byte, out any) error {
	if err := canon.Decode(pb, out); err != nil {
		return fail(refusal.Schema, "%v", err)
	}
	return nil
}

// previous opens context.previous as an envelope of the draft's type and decodes its payload into out. It isn't
// trusted: it only feeds the diff and the version check, and the server checks versions again at import.
func (c *Checked) previous(out any) (bool, error) {
	if len(c.Draft.Context.Previous) == 0 {
		return false, nil
	}
	o, code, err := envelope.Open(c.Draft.Context.Previous, c.Draft.InstallationID)
	if code != refusal.OK {
		return false, fail(code, "context previous: %v", err)
	}
	if o.Env.Type != c.Draft.Type {
		return false, fail(refusal.Envelope, "context previous is a %s", o.Env.Type)
	}
	if code, err := o.Decode(out); code != refusal.OK {
		return false, fail(code, "context previous: %v", err)
	}
	c.PreviousPayload = o.PayloadBytes
	return true, nil
}

func rootQuorum(name string, p *payload.Policy, only []string) Quorum {
	keys := policy.RootKeys(p)
	if len(only) > 0 {
		for id := range keys {
			if !slices.Contains(only, id) {
				delete(keys, id)
			}
		}
	}
	return Quorum{Name: name, Keys: keys, Threshold: int(p.Roots.Threshold)}
}

func sameRoots(a, b payload.Roots) bool {
	if a.Threshold != b.Threshold || len(a.Keys) != len(b.Keys) {
		return false
	}
	m := map[string]string{}
	for _, k := range a.Keys {
		m[k.KeyID] = k.Pub
	}
	for _, k := range b.Keys {
		if m[k.KeyID] != k.Pub {
			return false
		}
	}
	return true
}

func (c *Checked) policy(pb []byte, pins []string) error {
	var p payload.Policy
	if err := decode(pb, &p); err != nil {
		return err
	}
	c.Policy = &p
	if c.Current == nil {
		if p.PolicyVersion != 1 {
			c.Warnings = append(c.Warnings, fmt.Sprintf("first POLICY with policy_version %d", p.PolicyVersion))
		}
		c.Rule = Rule{AllOf: []Quorum{rootQuorum("trust root (pinned keys of this first POLICY)", &p, pins)}}
		return nil
	}
	cur := c.Current
	if len(c.Draft.Context.Previous) > 0 {
		c.Warnings = append(c.Warnings, "context previous ignored for POLICY: the diff is against the newest POLICY of the chain")
	}
	c.PreviousPayload, _ = canon.Marshal(cur)
	if p.PolicyVersion <= cur.PolicyVersion {
		return fail(refusal.VersionRollback, "policy_version %d not above %d", p.PolicyVersion, cur.PolicyVersion)
	}
	if policy.Downgrade(cur, &p) && (p.DowngradeAck == nil || !*p.DowngradeAck) {
		return fail(refusal.DowngradeUnacked, "the policy lowers security and lacks downgrade_ack")
	}
	c.Rule = Rule{AllOf: []Quorum{rootQuorum(fmt.Sprintf("trust root of POLICY %d", cur.PolicyVersion), cur, nil)}}
	if !sameRoots(cur.Roots, p.Roots) {
		c.Rule.AllOf = append(c.Rule.AllOf, rootQuorum(fmt.Sprintf("new trust root of POLICY %d", p.PolicyVersion), &p, nil))
	}
	return nil
}

func (c *Checked) baseline(pb []byte) error {
	var b payload.Baseline
	if err := decode(pb, &b); err != nil {
		return err
	}
	c.Baseline = &b
	var prev payload.Baseline
	if ok, err := c.previous(&prev); err != nil {
		return err
	} else if ok && b.BaselineVersion <= prev.BaselineVersion {
		return fail(refusal.VersionRollback, "baseline_version %d not above %d", b.BaselineVersion, prev.BaselineVersion)
	}
	g := c.governing()
	c.Rule = Rule{AllOf: []Quorum{rootQuorum(fmt.Sprintf("trust root of POLICY %d", g.PolicyVersion), g, nil)}}
	return nil
}

func catalogQuorum(p *payload.Policy, n int64, what string) Quorum {
	return Quorum{Name: fmt.Sprintf("catalog signers of POLICY %d (%s)", p.PolicyVersion, what), Keys: policy.CatalogKeys(p), Threshold: int(max(n, 1))}
}

func (c *Checked) task(pb []byte) error {
	var t payload.Task
	if err := decode(pb, &t); err != nil {
		return err
	}
	c.Task = &t
	var prev payload.Task
	if ok, err := c.previous(&prev); err != nil {
		return err
	} else if ok && prev.TaskID != t.TaskID {
		return fail(refusal.Envelope, "context previous is task %s, not %s", prev.TaskID, t.TaskID)
	}
	hist := risk.Level(c.Draft.Context.HistoryRisk)
	if hist != "" && !risk.Valid(hist) {
		return fail(refusal.Schema, "context history_risk %q", hist)
	}
	in := risk.Task{Kind: t.Kind, Action: t.Action, Declared: risk.Level(t.Risk), RunAs: t.RunAs, Network: t.Network,
		Reboot: t.Reboot, History: hist, SandboxRestricted: t.Sandbox != nil}
	for _, f := range c.Current.RiskFloors {
		if f.TaskID == t.TaskID {
			in.PolicyFloor = risk.Higher(risk.Level(f.MinRisk), in.PolicyFloor)
		}
	}
	for _, e := range c.Current.RiskExceptions {
		if e.TaskID == t.TaskID && e.TaskDigest == c.Digest {
			in.Exception = true
		}
	}
	eff, code := risk.Effective(in)
	if code != refusal.OK {
		return fail(code, "effective risk")
	}
	c.Effective = eff
	c.Rule = Rule{AllOf: []Quorum{catalogQuorum(c.Current, policy.CatalogThreshold(c.Current, string(eff)), "effective risk "+string(eff))}}
	return nil
}

func (c *Checked) catalog(pb []byte) error {
	var cat payload.Catalog
	if err := decode(pb, &cat); err != nil {
		return err
	}
	c.Catalog = &cat
	var prev payload.Catalog
	if ok, err := c.previous(&prev); err != nil {
		return err
	} else if ok && cat.Generation <= prev.Generation {
		return fail(refusal.VersionRollback, "generation %d not above %d", cat.Generation, prev.Generation)
	}
	if cat.Generation < c.governing().MinCatalogGeneration {
		return fail(refusal.VersionRollback, "generation %d below min_catalog_generation %d", cat.Generation, c.Current.MinCatalogGeneration)
	}
	for i, raw := range c.Draft.Context.Items {
		o, code, err := envelope.Open(raw, c.Draft.InstallationID)
		if code != refusal.OK {
			return fail(code, "context item %d: %v", i+1, err)
		}
		var t payload.Task
		if o.Env.Type == "CONFIG_ITEM" {
			var ci payload.ConfigItem
			if code, _, err := o.DecodeChecked(&ci); code != refusal.OK {
				return fail(code, "context item %d: %v", i+1, err)
			}
			c.Items[o.DigestString()] = Item{Digest: o.DigestString(), Config: &ci}
			continue
		}
		if o.Env.Type != "TASK" {
			c.Warnings = append(c.Warnings, fmt.Sprintf("context item %s is a %s (not shown)", o.DigestString(), o.Env.Type))
			continue
		}
		if code, _, err := o.DecodeChecked(&t); code != refusal.OK {
			return fail(code, "context item %d: %v", i+1, err)
		}
		c.Items[o.DigestString()] = Item{Digest: o.DigestString(), Task: t}
	}
	egress := 0
	for _, d := range cat.Active {
		it, ok := c.Items[d]
		if !ok {
			c.Warnings = append(c.Warnings, "active digest "+d+" is not in the draft's context: the review can't show what it is")
		}
		if ok && it.Config != nil && it.Config.Kind == "egress_rules" {
			egress++
		}
	}
	if egress > 1 {
		return fail(refusal.Schema, "the catalog activates %d egress_rules items; at most one (N259)", egress)
	}
	c.Rule = Rule{AllOf: []Quorum{catalogQuorum(c.governing(), 1, "one signer")}}
	return nil
}

// configItem checks a CONFIG_ITEM (Common 5.5): the semantic checks (RE2, private CIDRs) and the catalog threshold of
// its kind (log_filters change, egress_rules privileged).
func (c *Checked) configItem(pb []byte) error {
	var ci payload.ConfigItem
	if err := decode(pb, &ci); err != nil {
		return err
	}
	c.Config = &ci
	var prev payload.ConfigItem
	if ok, err := c.previous(&prev); err != nil {
		return err
	} else if ok && (prev.ItemID != ci.ItemID || prev.Kind != ci.Kind) {
		return fail(refusal.Envelope, "context previous is %s %s, not %s %s", prev.Kind, prev.ItemID, ci.Kind, ci.ItemID)
	}
	v, _ := canon.Parse(pb)
	if code, path := semantic.Check("CONFIG_ITEM", v); code != refusal.OK {
		return fail(code, "semantic check at %s", path)
	}
	th := payload.ConfigThreshold(ci.Kind)
	c.Rule = Rule{AllOf: []Quorum{catalogQuorum(c.Current, policy.CatalogThreshold(c.Current, th), ci.Kind+": threshold "+th)}}
	return nil
}

// RevocationDoc is the revocation.Doc of an ordinary revocation payload with its object digest.
func RevocationDoc(r *payload.Revocation, digest string) revocation.Doc {
	d := revocation.Doc{Seq: r.RevocationSeq, Checkpoint: r.Checkpoint, Digest: digest}
	for _, it := range r.Items {
		d.Items = append(d.Items, it.String())
	}
	if r.PrevDigest != nil {
		d.PrevDigest = *r.PrevDigest
	}
	if r.Checkpoint {
		d.CheckpointSet, d.Part, d.Parts, d.HeadDigest, d.Recovery = r.CheckpointSet, int(r.Part), int(r.Parts), r.HeadDigest, r.Recovery
		if r.CheckpointBase != nil {
			d.CheckpointBase = *r.CheckpointBase
		}
	}
	return d
}

// OpenedRevocationDoc is RevocationDoc for a received envelope: the object digest, and for a recovery part the signed
// payload bytes its head is checked over (revocation.RecoveryHeadPayload, HLD R191). A payload the head can't be
// computed over is refused with that code.
func OpenedRevocationDoc(o *envelope.Opened, r *payload.Revocation) (revocation.Doc, refusal.Code) {
	d := RevocationDoc(r, o.DigestString())
	if r.Recovery {
		if _, code := revocation.RecoveryHeadPayload(o.PayloadBytes); code != refusal.OK {
			return d, code
		}
		d.Payload = o.PayloadBytes
	}
	return d, refusal.OK
}

// RevocationSigners is who signed a REVOCATION under p for the C2 rule: the trust root when its threshold of valid
// root signatures is met, and the distinct catalog keys of p with a valid signature.
func RevocationSigners(o *envelope.Opened, p *payload.Policy) revocation.Signed {
	return revocation.Signed{TrustRoot: int64(len(o.ValidKeys(policy.RootKeys(p)))) >= p.Roots.Threshold,
		Catalog: o.ValidKeys(policy.CatalogKeys(p))}
}

// RevocationRule is the C2 signer rule for an ordinary revocation under p (Common 5.7, R152): one catalog signer
// when every item is a task_digest or config_digest, else the privileged catalog threshold; or the trust root.
func RevocationRule(p *payload.Policy, r *payload.Revocation) Rule {
	t := policy.CatalogThreshold(p, "privileged")
	st := revocation.State{Threshold: int(t)}
	n := st.Needed(RevocationDoc(r, ""))
	what := "task/config digests only: one signer"
	if slices.ContainsFunc(r.Items, func(i payload.RevItem) bool { return i.Kind != "task_digest" && i.Kind != "config_digest" }) {
		what = "privileged threshold"
	}
	if r.Checkpoint {
		what = "checkpoint part: privileged threshold"
	}
	root := rootQuorum(fmt.Sprintf("trust root of POLICY %d", p.PolicyVersion), p, nil)
	return Rule{AllOf: []Quorum{catalogQuorum(p, int64(n), what)}, Or: &root}
}

func (c *Checked) revocation(pb []byte) error {
	var r payload.Revocation
	if err := decode(pb, &r); err != nil {
		return err
	}
	c.Revocation = &r
	if r.Checkpoint {
		return c.checkpoint(pb)
	}
	if c.Pending != nil {
		return fail(refusal.Envelope, "only checkpoint parts are judged under a round's POLICY")
	}
	trusted := policy.CatalogKeys(c.Current)
	for id, k := range policy.RootKeys(c.Current) {
		trusted[id] = k
	}
	for i, raw := range c.Draft.Context.Revocations {
		o, code, err := envelope.Open(raw, c.Draft.InstallationID)
		if code != refusal.OK {
			return fail(code, "context revocation %d: %v", i+1, err)
		}
		var h payload.Revocation
		if o.Env.Type != "REVOCATION" {
			return fail(refusal.Envelope, "context revocation %d is a %s", i+1, o.Env.Type)
		}
		if code, _, err := o.DecodeChecked(&h); code != refusal.OK {
			return fail(code, "context revocation %d: %v", i+1, err)
		}
		hd := RevocationDoc(&h, o.DigestString())
		c.History = append(c.History, revocation.Ordinary{Seq: h.RevocationSeq, Digest: hd.Digest, PrevDigest: hd.PrevDigest,
			Signers: o.ValidKeys(trusted)})
	}
	if err := revocation.CheckOrdinary(c.History, RevocationDoc(&r, c.Digest), revocation.SignContext{}); err != nil {
		return fail(refusal.RevocationFork, "%v", err)
	}
	c.Rule = RevocationRule(c.Current, &r)
	return nil
}

// checkpoint checks one part of a checkpoint set: the part is the set's entry at its index, and the whole set
// passes VerifyCheckpointSet without the journal (mmp-sign adds it, VerifyCheckpoint). A recovery part needs the
// trust root alone (HLD R190); any other part the privileged catalog threshold or the trust root.
func (c *Checked) checkpoint(pb []byte) error {
	r := c.Revocation
	ctx := c.Draft.Context
	if ctx.Checkpoint == nil || int(r.Part) > len(ctx.Set) || int(r.Parts) != len(ctx.Set) {
		return fail(refusal.Schema, "the draft carries no checkpoint source or set")
	}
	mine, err := canon.Canonicalize(ctx.Set[r.Part-1])
	if err != nil || !bytes.Equal(mine, pb) {
		return fail(refusal.Schema, "part %d isn't the set's part %d", r.Part, r.Part)
	}
	if _, err := c.VerifyCheckpoint(revocation.SignContext{}); err != nil {
		return err
	}
	if r.Recovery {
		h, code := revocation.RecoveryHeadPayload(pb)
		if code != refusal.OK || h != r.HeadDigest {
			return fail(refusal.Schema, "recovery head %s, the payload gives %s", r.HeadDigest, h)
		}
		root := rootQuorum(fmt.Sprintf("trust root of POLICY %d", c.Current.PolicyVersion), c.Current, nil)
		c.Rule = Rule{AllOf: []Quorum{root}}
		return nil
	}
	// In a signer-removal round the set is signed by the keys that remain (the round's POLICY, HLD R155): a
	// signature by the removed key never counts.
	c.Rule = RevocationRule(c.governing(), r)
	return nil
}

// VerifyCheckpoint runs VerifyCheckpointSet for a checked checkpoint part with the signer's journal context.
func (c *Checked) VerifyCheckpoint(sc revocation.SignContext) (revocation.Result, error) {
	ctx := c.Draft.Context
	var parts [][]byte
	for i, raw := range ctx.Set {
		b, err := canon.Canonicalize(raw)
		if err != nil {
			return revocation.Result{}, fail(refusal.NonCanonical, "set part %d: %v", i+1, err)
		}
		parts = append(parts, b)
	}
	res, err := VerifyCheckpointSet(c.Chain, c.Draft.InstallationID, *ctx.Checkpoint, parts, sc)
	c.CheckpointTail = res
	return res, err
}

func (c *Checked) verifySigs() error {
	raw, err := c.Draft.EnvelopeJSON()
	if err != nil {
		return err
	}
	o, code, err := envelope.Open(raw, c.Draft.InstallationID)
	if code != refusal.OK {
		return fail(code, "%v", err)
	}
	keys := c.Rule.Keys()
	c.Valid = o.ValidKeys(keys)
	seen := map[string]bool{}
	for _, s := range c.Draft.Sigs {
		if seen[s.KeyID] {
			return fail(refusal.Envelope, "two signatures by %s", s.KeyID)
		}
		seen[s.KeyID] = true
		if _, ok := keys[s.KeyID]; !ok {
			return fail(refusal.SigThreshold, "signature by %s, a key that doesn't count for this %s", s.KeyID, c.Draft.Type)
		}
		if !slices.Contains(c.Valid, s.KeyID) {
			return fail(refusal.Envelope, "signature by %s doesn't verify: the draft changed after it was signed", s.KeyID)
		}
	}
	sort.Strings(c.Valid)
	return nil
}

// Sign adds s's signature to the draft. The key must count for the draft's rule.
func (c *Checked) Sign(s signer.Signer) error {
	if !c.Rule.Counts(s.KeyID()) {
		return fmt.Errorf("key %s doesn't count for this %s (not a key the rule names)", s.KeyID(), c.Draft.Type)
	}
	env, err := c.Draft.Envelope()
	if err != nil {
		return err
	}
	if err := signer.SignEnvelope(env, s); err != nil {
		return err
	}
	c.Draft.Sigs = env.Sigs
	return c.verifySigs()
}

// Complete reports whether the signatures meet the rule.
func (c *Checked) Complete() bool { return c.Rule.Met(c.Valid) }

// ErrIncomplete is returned when an envelope is asked for below the threshold.
var ErrIncomplete = errors.New("draft: signatures don't meet the rule yet")
