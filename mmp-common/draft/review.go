// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package draft

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
	"unicode"

	"mmp/common/canon"
	"mmp/common/ids"
	"mmp/common/payload"
	"mmp/common/policy"
	"mmp/common/webauthn"
)

// Review is the human-readable review of LLD Server 6.1 step 2: for a root-profile task the writable paths first;
// then what the object is and the diff against the previous signed version (keys, approvers with authenticator
// type, thresholds, downgrade flags; a task's full script, parameters and effective risk), the warnings, and who has
// signed and who still must.
func Review(c *Checked) string {
	var w bytes.Buffer
	d := c.Draft
	if c.Task != nil {
		rootProfile(&w, c.Task)
	}
	fmt.Fprintf(&w, "=== mmp-sign review: %s ===\n", title(c))
	fmt.Fprintf(&w, "installation   %s\nobject digest  %s\n", d.InstallationID, c.Digest)
	if n := len(c.Chain); n > 0 {
		how := "from the configured trust root"
		fmt.Fprintf(&w, "POLICY chain   versions 1..%d verified %s; judged under POLICY %d\n", c.Chain[n-1].PolicyVersion, how, c.Current.PolicyVersion)
	} else {
		how := "its roots checked against the configured trust root"
		if c.Bootstrap {
			how = "BOOTSTRAP, self-vouched: no trust root configured"
		}
		fmt.Fprintf(&w, "POLICY chain   none (this is the first POLICY; %s)\n", how)
	}
	if r := d.Context.Round; r != nil {
		fmt.Fprintf(&w, "\n*** SIGNING ROUND %s: these drafts belong together; sign all of them in this round ***\n", r.ID)
		fmt.Fprintf(&w, "    %s\n    why: %s\n    import the POLICY first, then the others\n", strings.Join(r.Drafts, " + "), r.Reason)
		if r.PolicyDigest != "" {
			fmt.Fprintf(&w, "    round POLICY digest %s (compare with that draft's review)\n", r.PolicyDigest)
		}
		w.WriteString("\n")
	}
	for _, x := range c.Warnings {
		fmt.Fprintf(&w, "WARNING: %s\n", x)
	}
	w.WriteString("\n")
	switch {
	case c.Policy != nil:
		reviewPolicy(&w, c)
	case c.Baseline != nil:
		reviewBaseline(&w, c)
	case c.Task != nil:
		reviewTask(&w, c)
	case c.Catalog != nil:
		reviewCatalog(&w, c)
	case c.Config != nil:
		reviewConfig(&w, c)
	case c.Revocation != nil:
		reviewRevocation(&w, c)
	}
	w.WriteString("\n--- payload diff against the previous signed version ---\n")
	if c.PreviousPayload == nil {
		w.WriteString("(no previous version: the whole payload is new)\n")
	}
	w.WriteString(LineDiff(pretty(c.PreviousPayload, c.Task != nil), pretty(mustPayload(d), c.Task != nil)))
	if c.Policy != nil {
		if why := policy.ApproverShortfall(c.Policy); why != "" {
			// A warning, not a refusal: the trust root decides (the signer may not have used mmp-admin export).
			w.WriteString("\n" + strings.Repeat("!", 100) + "\n")
			fmt.Fprintf(&w, "WARNING: %s\n", why)
			w.WriteString("  Privileged tasks and jobs outside their window always need an approval (Common 8.1, D25); such jobs\n")
			w.WriteString("  will wait until they lapse. Sign only if that is intended.\n")
			w.WriteString(strings.Repeat("!", 100) + "\n")
		}
	}
	w.WriteString("\n--- signatures ---\n")
	if len(d.Sigs) == 0 {
		w.WriteString("  none yet\n")
	}
	for _, s := range d.Sigs {
		fmt.Fprintf(&w, "  %s %s (valid)\n", s.Alg, s.KeyID)
	}
	w.WriteString(c.Rule.Status(c.Valid) + "\n")
	return w.String()
}

func title(c *Checked) string {
	switch {
	case c.Policy != nil:
		return fmt.Sprintf("POLICY version %d", c.Policy.PolicyVersion)
	case c.Baseline != nil:
		return fmt.Sprintf("BASELINE version %d", c.Baseline.BaselineVersion)
	case c.Task != nil:
		return fmt.Sprintf("TASK %s %s (effective risk %s)", c.Task.TaskID, c.Task.Version, c.Effective)
	case c.Catalog != nil:
		return fmt.Sprintf("CATALOG generation %d", c.Catalog.Generation)
	case c.Config != nil:
		return fmt.Sprintf("CONFIG_ITEM %s %s %s (threshold %s)", c.Config.Kind, c.Config.ItemID, c.Config.Version, payload.ConfigThreshold(c.Config.Kind))
	case c.Revocation != nil:
		return fmt.Sprintf("REVOCATION seq %d", c.Revocation.RevocationSeq)
	}
	return c.Draft.Type
}

func mustPayload(d *Draft) []byte { b, _ := d.PayloadBytes(); return b }

// pretty indents a JCS payload (members sorted); a task body is replaced by a marker, it is shown and diffed apart.
func pretty(b []byte, task bool) []string {
	if b == nil {
		return nil
	}
	if task {
		if v, err := canon.Parse(b); err == nil {
			if m, ok := v.(map[string]any); ok {
				if _, has := m["body"]; has {
					m["body"] = "<script body, shown separately>"
				}
				b, _ = canon.Canonical(m)
			}
		}
	}
	var out bytes.Buffer
	if err := json.Indent(&out, b, "", "  "); err != nil {
		return strings.Split(string(b), "\n")
	}
	return strings.Split(out.String(), "\n")
}

func rootProfile(w *bytes.Buffer, t *payload.Task) {
	if t.Sandbox == nil {
		return
	}
	paths, _ := t.Sandbox["ReadWritePaths"].([]any)
	w.WriteString("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!\n")
	w.WriteString("!!! ROOT PROFILE TASK (sandbox, Common 7.2): it runs as root and may WRITE to:\n")
	if len(paths) == 0 {
		w.WriteString("!!!   (no ReadWritePaths)\n")
	}
	for _, p := range paths {
		fmt.Fprintf(w, "!!!   %s\n", visible(fmt.Sprint(p)))
	}
	w.WriteString("!!! Writing the configuration of a root service that loads code is equivalent to\n")
	w.WriteString("!!! root and isn't covered by the deny list (HLD R172). Check every path.\n")
	w.WriteString("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!\n\n")
}

// visible escapes everything that could hide text from a reviewer: control characters (except tab), bidi and other
// format characters, and invisible separators.
func visible(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == '\t' || r == '\n' || (unicode.IsPrint(r) && !unicode.Is(unicode.Cf, r)) {
			b.WriteRune(r)
		} else {
			fmt.Fprintf(&b, "\\u{%04X}", r)
		}
	}
	return b.String()
}

// Hidden reports whether s holds characters visible() escapes.
func Hidden(s string) bool { return visible(s) != s }

func reviewTask(w *bytes.Buffer, c *Checked) {
	t := c.Task
	fmt.Fprintf(w, "task           %s %s  %q\n", t.TaskID, t.Version, visible(t.Name))
	fmt.Fprintf(w, "description    %s\n", visible(t.Description))
	fmt.Fprintf(w, "EFFECTIVE RISK %s  (declared %s; history %s; catalog signers needed: %d)\n", c.Effective, t.Risk,
		orDash(c.Draft.Context.HistoryRisk), policy.CatalogThreshold(c.Current, string(c.Effective)))
	fmt.Fprintf(w, "kind %s  interpreter %s  action %s  run_as %s  network %s  reboot %s  timeout %ds\n",
		t.Kind, orDash(t.Interpreter), orDash(t.Action), orDash(t.RunAs), orDash(t.Network), orDash(t.Reboot), t.TimeoutS)
	var oss []string
	for _, o := range t.OS {
		oss = append(oss, o.Family+" >= "+o.MinVersion)
	}
	fmt.Fprintf(w, "os             %s\n", strings.Join(oss, ", "))
	w.WriteString("parameters\n")
	if len(t.Params) == 0 {
		w.WriteString("  (none)\n")
	}
	names := make([]string, 0, len(t.Params))
	for n := range t.Params {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		b, _ := canon.Marshal(t.Params[n])
		fmt.Fprintf(w, "  %s: %s\n", n, visible(string(b)))
	}
	if t.Kind == "script" {
		lines := strings.Split(strings.TrimSuffix(t.Body, "\n"), "\n")
		fmt.Fprintf(w, "--- full script body (%d lines, sha256 %s) ---\n", len(lines), sum(t.Body))
		for i, l := range lines {
			fmt.Fprintf(w, "%4d | %s\n", i+1, visible(l))
		}
		w.WriteString("--- end of script body ---\n")
		if Hidden(t.Body) {
			w.WriteString("WARNING: the body holds control, format or invisible characters (shown as \\u{…})\n")
		}
		var prev payload.Task
		if c.PreviousPayload != nil && canon.Decode(c.PreviousPayload, &prev) == nil {
			fmt.Fprintf(w, "--- body diff against %s %s ---\n", prev.TaskID, prev.Version)
			w.WriteString(LineDiff(strings.Split(strings.TrimSuffix(visible(prev.Body), "\n"), "\n"), strings.Split(strings.TrimSuffix(visible(t.Body), "\n"), "\n")))
		}
	}
}

func sum(s string) string { h := sha256.Sum256([]byte(s)); return ids.FormatDigest(h[:])[7:23] + "…" }

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func diffSet(w *bytes.Buffer, what string, old, cur map[string]string) {
	var lines []string
	for k, v := range cur {
		if ov, ok := old[k]; !ok {
			lines = append(lines, "  + ADDED   "+v)
		} else if ov != v {
			lines = append(lines, "  ~ CHANGED "+ov+"  =>  "+v)
		}
	}
	for k, v := range old {
		if _, ok := cur[k]; !ok {
			lines = append(lines, "  - REMOVED "+v)
		}
	}
	sort.Strings(lines)
	if len(lines) == 0 {
		fmt.Fprintf(w, "%s: unchanged (%d)\n", what, len(cur))
		return
	}
	fmt.Fprintf(w, "%s:\n%s\n", what, strings.Join(lines, "\n"))
}

func authenticator(a webauthn.Approver) string {
	alg := map[int]string{-7: "ES256", -8: "EdDSA"}[a.Alg]
	if alg == "" {
		alg = fmt.Sprint(a.Alg)
	}
	bound := "synced/software passkey (not device-bound)"
	if a.DeviceBound {
		bound = "device-bound authenticator"
	}
	aaguid := ""
	if a.AAGUID != "" {
		aaguid = " aaguid " + a.AAGUID
	}
	return fmt.Sprintf("%q %s, %s %s%s, roles %s", a.DisplayName, a.KeyID, bound, alg, aaguid, strings.Join(a.Roles, ","))
}

func policySets(p *payload.Policy) map[string]map[string]string {
	s := map[string]map[string]string{"roots": {}, "catalog": {}, "job": {}, "tls": {}, "device": {}, "approvers": {}}
	if p == nil {
		return s
	}
	for _, k := range p.Roots.Keys {
		s["roots"][k.KeyID] = k.KeyID
	}
	for _, k := range p.CatalogSigners {
		s["catalog"][k.KeyID] = fmt.Sprintf("%s %q", k.KeyID, k.Name)
	}
	for _, k := range p.ServerJobKeys {
		s["job"][k.KeyID] = fmt.Sprintf("%s %s valid %d..%d", k.KeyID, k.Alg, k.NotBefore, k.NotAfter)
	}
	for _, k := range p.ServerTLSCAs {
		s["tls"][k.SPKISHA256] = "spki " + k.SPKISHA256
	}
	for _, k := range p.DeviceCAs {
		s["device"][k] = "certificate " + sum(k)
	}
	for _, a := range p.Approvers {
		s["approvers"][a.KeyID] = authenticator(a)
	}
	return s
}

func reviewPolicy(w *bytes.Buffer, c *Checked) {
	p, cur := c.Policy, c.Current
	old := policySets(cur)
	now := policySets(p)
	var oldRoot, oldMode string
	oldTh := map[string]int64{}
	if cur != nil {
		oldRoot = fmt.Sprint(cur.Roots.Threshold)
		oldMode = cur.Mode
		oldTh = cur.CatalogThresholds
		if policy.Downgrade(cur, p) {
			w.WriteString("!!! DOWNGRADE: this policy lowers security (Common 5.1 step 4); downgrade_ack is set\n")
		}
	}
	fmt.Fprintf(w, "mode           %s%s\n", p.Mode, was(oldMode, p.Mode))
	fmt.Fprintf(w, "root threshold %d of %d%s\n", p.Roots.Threshold, len(p.Roots.Keys), was(oldRoot, fmt.Sprint(p.Roots.Threshold)))
	for _, r := range []string{"read-only", "change", "privileged"} {
		o := ""
		if cur != nil {
			o = fmt.Sprint(oldTh[r])
		}
		fmt.Fprintf(w, "catalog threshold %-10s %d%s\n", r, p.CatalogThresholds[r], was(o, fmt.Sprint(p.CatalogThresholds[r])))
	}
	diffSet(w, "trust root keys", old["roots"], now["roots"])
	diffSet(w, "catalog signers", old["catalog"], now["catalog"])
	diffSet(w, "approvers (with authenticator type)", old["approvers"], now["approvers"])
	diffSet(w, "server job keys", old["job"], now["job"])
	diffSet(w, "server TLS CAs", old["tls"], now["tls"])
	diffSet(w, "device CAs", old["device"], now["device"])
	if cur != nil && cur.MinJobPolicyVersion != p.MinJobPolicyVersion {
		fmt.Fprintf(w, "min_job_policy_version %d => %d\n", cur.MinJobPolicyVersion, p.MinJobPolicyVersion)
	}
}

func was(old, now string) string {
	if old == "" || old == now {
		return ""
	}
	return "   (CHANGED, was " + old + ")"
}

func reviewBaseline(w *bytes.Buffer, c *Checked) {
	var prev payload.Baseline
	if c.PreviousPayload != nil {
		canon.Decode(c.PreviousPayload, &prev)
		fmt.Fprintf(w, "baseline_version %d => %d\n", prev.BaselineVersion, c.Baseline.BaselineVersion)
	}
	old, now := map[string]string{}, map[string]string{}
	for n, cl := range prev.Classes {
		b, _ := canon.Marshal(cl)
		old[n] = "class " + n + " " + sum(string(b))
	}
	for n, cl := range c.Baseline.Classes {
		b, _ := canon.Marshal(cl)
		now[n] = "class " + n + " " + sum(string(b))
	}
	diffSet(w, "classes (limits in the payload diff below)", old, now)
}

func reviewConfig(w *bytes.Buffer, c *Checked) {
	ci := c.Config
	fmt.Fprintf(w, "config item    %s %s  kind %s\nTHRESHOLD      %s (catalog signers needed: %d)\n", ci.ItemID, ci.Version, ci.Kind,
		payload.ConfigThreshold(ci.Kind), policy.CatalogThreshold(c.Current, payload.ConfigThreshold(ci.Kind)))
	if ci.Kind == "egress_rules" {
		w.WriteString("EGRESS RULES apply to EVERY device once a CATALOG activates this item (at most one active, N259):\n")
		var e payload.EgressRules
		if canon.Decode(ci.Body, &e) == nil {
			for _, h := range e.Hosts {
				fmt.Fprintf(w, "  host %s ports %v (%s)\n", visible(h.Host), h.Ports, visible(h.Purpose))
			}
			for _, r := range e.InternalRepos {
				fmt.Fprintf(w, "  INTERNAL (private address allowed) %s cidrs %v ports %v\n", visible(r.Host), r.CIDRs, r.Ports)
			}
			for _, m := range e.MirrorDomains {
				fmt.Fprintf(w, "  mirror domains (%s) %v\n", visible(m.Distro), m.Domains)
			}
		}
	}
}

func reviewCatalog(w *bytes.Buffer, c *Checked) {
	var prev payload.Catalog
	if c.PreviousPayload != nil {
		canon.Decode(c.PreviousPayload, &prev)
		fmt.Fprintf(w, "generation %d => %d\n", prev.Generation, c.Catalog.Generation)
	}
	desc := func(d string) string {
		if it, ok := c.Items[d]; ok && it.Config != nil {
			return fmt.Sprintf("CONFIG_ITEM %s %s %s  %s", it.Config.Kind, it.Config.ItemID, it.Config.Version, d)
		}
		if it, ok := c.Items[d]; ok {
			return fmt.Sprintf("%s %s %q risk %s  %s", it.Task.TaskID, it.Task.Version, visible(it.Task.Name), it.Task.Risk, d)
		}
		return "UNKNOWN ITEM " + d
	}
	old, now := map[string]string{}, map[string]string{}
	for _, d := range prev.Active {
		old[d] = desc(d)
	}
	for _, d := range c.Catalog.Active {
		now[d] = desc(d)
	}
	diffSet(w, "active items", old, now)
}

func reviewRevocation(w *bytes.Buffer, c *Checked) {
	r := c.Revocation
	if r.Checkpoint {
		reviewCheckpoint(w, c)
		return
	}
	prev := "null (first revocation)"
	if r.PrevDigest != nil {
		prev = *r.PrevDigest
	}
	fmt.Fprintf(w, "revocation_seq %d\nprev_digest    %s\nreason         %s\n", r.RevocationSeq, prev, visible(r.Reason))
	fmt.Fprintf(w, "history        %d stored ordinary revocations, linked by prev_digest (checked)\n", len(c.History))
	w.WriteString("items revoked (permanently; Common 5.7):\n")
	for _, it := range r.Items {
		fmt.Fprintf(w, "  %s %s\n", it.Kind, visible(it.Ref))
	}
}

// reviewCheckpoint shows one part of a checkpoint set (LLD Server 6.1 step 5): the set, the checked history, the
// diff against the baseline set (nothing may be dropped; the check refuses that) and the part's items.
func reviewCheckpoint(w *bytes.Buffer, c *Checked) {
	r := c.Revocation
	src := c.Draft.Context.Checkpoint
	var base int64
	if r.CheckpointBase != nil {
		base = *r.CheckpointBase
	}
	kind := "checkpoint set"
	if r.Recovery {
		kind = "DECLARED RECOVERY SET (trust root only; HLD R185, R190)"
	}
	fmt.Fprintf(w, "%s %s, part %d of %d\nrevocation_seq  %d (checkpoint_base %d)\nhead_digest     %s\nreason          %s\n",
		kind, r.CheckpointSet, r.Part, r.Parts, r.RevocationSeq, base, r.HeadDigest, visible(r.Reason))
	baseItems := map[string]bool{}
	baseName := "none (first set)"
	for i, rec := range src.Baseline {
		if _, br, err := openRev(rec.Envelope, c.Draft.InstallationID); err == nil {
			if i == 0 {
				baseName = fmt.Sprintf("set %s, %d part(s), recorded under POLICY %d", br.CheckpointSet, len(src.Baseline), rec.PolicyVersion)
			}
			for _, it := range br.Items {
				baseItems[it.String()] = true
			}
		}
	}
	fmt.Fprintf(w, "baseline        %s\nsource          %d ordinary revocation(s) above the baseline, each checked under its recorded POLICY\n",
		baseName, len(src.Source))
	if t := c.CheckpointTail.Tail; len(t) > 0 {
		fmt.Fprintf(w, "UNVOUCHED TAIL  seqs %v: signed by no current catalog signer nor the trust root; confirm them from your records\n", t)
	}
	if d := c.CheckpointTail.Declared; len(d) > 0 {
		fmt.Fprintf(w, "DECLARED items (no revocation in the available history; gaps %v):\n", c.CheckpointTail.Gaps)
		for _, it := range d {
			fmt.Fprintf(w, "  %s\n", visible(it))
		}
	}
	all := map[string]bool{}
	for _, raw := range c.Draft.Context.Set {
		var p payload.Revocation
		if b, err := canon.Canonicalize(raw); err == nil && canon.Decode(b, &p) == nil {
			for _, it := range p.Items {
				all[it.String()] = true
			}
		}
	}
	added := 0
	for it := range all {
		if !baseItems[it] {
			added++
		}
	}
	fmt.Fprintf(w, "set union       %d items: %d from the baseline, %d added since (nothing dropped: checked)\n", len(all), len(baseItems), added)
	fmt.Fprintf(w, "items in this part (%d):\n", len(r.Items))
	for _, it := range r.Items {
		mark := " "
		if !baseItems[it.String()] {
			mark = "+"
		}
		fmt.Fprintf(w, "  %s %s %s\n", mark, it.Kind, visible(it.Ref))
	}
}

// LineDiff is a plain line diff: " " kept, "-" removed, "+" added, long unchanged runs folded.
func LineDiff(a, b []string) string {
	const maxCells = 4_000_000
	var out []string
	if len(a)*len(b) > maxCells {
		out = append(out, fmt.Sprintf("(too large for a line diff: %d => %d lines; the new version in full)", len(a), len(b)))
		for _, l := range b {
			out = append(out, "+ "+l)
		}
		return strings.Join(out, "\n") + "\n"
	}
	n, m := len(a), len(b)
	lcs := make([][]int, n+1)
	for i := range lcs {
		lcs[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if a[i] == b[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else {
				lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
			}
		}
	}
	type line struct {
		op   byte
		text string
	}
	var ls []line
	i, j := 0, 0
	for i < n || j < m {
		switch {
		case i < n && j < m && a[i] == b[j]:
			ls = append(ls, line{' ', a[i]})
			i++
			j++
		case i < n && (j == m || lcs[i+1][j] >= lcs[i][j+1]):
			ls = append(ls, line{'-', a[i]})
			i++
		default:
			ls = append(ls, line{'+', b[j]})
			j++
		}
	}
	changed := slices.ContainsFunc(ls, func(l line) bool { return l.op != ' ' })
	if !changed && n > 0 {
		return "(unchanged)\n"
	}
	for k := 0; k < len(ls); {
		if ls[k].op != ' ' {
			out = append(out, string(ls[k].op)+" "+ls[k].text)
			k++
			continue
		}
		e := k
		for e < len(ls) && ls[e].op == ' ' {
			e++
		}
		if e-k > 6 {
			for _, l := range ls[k : k+2] {
				out = append(out, "  "+l.text)
			}
			out = append(out, fmt.Sprintf("  … %d unchanged lines", e-k-4))
			for _, l := range ls[e-2 : e] {
				out = append(out, "  "+l.text)
			}
		} else {
			for _, l := range ls[k:e] {
				out = append(out, "  "+l.text)
			}
		}
		k = e
	}
	return strings.Join(out, "\n") + "\n"
}
