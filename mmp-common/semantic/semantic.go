// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package semantic runs the checks that follow the payload schema (LLD Common 4.5 step 6, R203, N78):
//  1. a key ID matches its public key (POLICY roots, catalog_signers, server_job_keys; DEVICE_RECORD executor_key);
//  2. an approver's key_id is "wa:" of its credential_id (POLICY approvers);
//  3. parameter patterns, standing-approval constraint patterns and the log_filters exclude/redact expressions are
//     valid RE2 (Go regexp), as written (N104);
//  4. every egress_rules internal_repos CIDR is private;
//     and (N110) a string parameter's default, or each item of a string_list default, matches its pattern
//     with the executor's anchored matcher (MatchParam);
//  5. a read-only script runs unprivileged (E_TASK_INVALID, Common 7.1);
//  6. a RESULT's output stays within its caps (Common 5.4.3, 13).
//
// The payload must already have passed schema.Validate. A failure returns the refusal code and the JSON pointer of
// the first failing member: members in JCS order as for the schema; within a key object, the public key before its
// key ID. Readings where the documents leave a detail open are listed in the READMEs (open points).
package semantic

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"

	"mmp/common/canon"
	"mmp/common/ids"
	"mmp/common/refusal"
	"mmp/common/schema"
)

// Caps of a RESULT (Common 5.4.3, 13).
const (
	OutputCap     = 768 << 10 // stdout + stderr, raw bytes
	StructuredCap = 256 << 10 // structured result, JCS bytes
)

// PrivateNets are the ranges an egress_rules CIDR must lie in (LLD Client 9.2 "private"; open point: RFC 1918 and
// IPv6 ULA only, not CGNAT).
var PrivateNets = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("fc00::/7"),
}

// Validate parses the payload, checks its schema and then the semantic rules.
func Validate(typ string, payload []byte) (refusal.Code, string, error) {
	v, err := canon.Parse(payload)
	if err != nil {
		return refusal.NonCanonical, "", err
	}
	if code, path := schema.ValidateValue(typ, v); code != refusal.OK {
		return code, path, fmt.Errorf("schema: refused at %q", path)
	}
	if code, path := Check(typ, v); code != refusal.OK {
		return code, path, fmt.Errorf("semantic: refused at %q", path)
	}
	return refusal.OK, "", nil
}

// Check runs the semantic rules on a schema-valid payload. Types without semantic rules pass.
func Check(typ string, v canon.Value) (refusal.Code, string) {
	p, ok := v.(map[string]any)
	if !ok {
		return refusal.Schema, ""
	}
	switch typ {
	case "POLICY":
		return policy(p)
	case "DEVICE_RECORD":
		if bad := key(obj(p["executor_key"]), "/executor_key", ""); bad != "" {
			return refusal.Schema, bad
		}
	case "TASK":
		return task(p)
	case "STANDING_APPROVAL":
		return standing(p)
	case "CONFIG_ITEM":
		return configItem(p)
	case "RESULT":
		return result(p)
	}
	return refusal.OK, ""
}

func obj(v any) map[string]any { m, _ := v.(map[string]any); return m }
func list(v any) []any         { l, _ := v.([]any); return l }
func str(v any) string         { s, _ := v.(string); return s }

func b64(s string) []byte {
	b, _ := base64.RawURLEncoding.DecodeString(s) // well-formed after the schema
	return b
}

// key: the public key must be usable (es256: a point on P-256), then key_id must be derived from it (Common 3).
func key(k map[string]any, path, alg string) string {
	if a := str(k["alg"]); a != "" {
		alg = a
	}
	raw := b64(str(k["pub"]))
	var want string
	if alg == "es256" {
		if _, err := ecdh.P256().NewPublicKey(raw); err != nil {
			return path + "/pub"
		}
		pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(raw[1:33]), Y: new(big.Int).SetBytes(raw[33:])}
		id, err := ids.P256KeyID(pub)
		if err != nil {
			return path + "/pub"
		}
		want = id
	} else {
		want = ids.Ed25519KeyID(ed25519.PublicKey(raw))
	}
	if str(k["key_id"]) != want {
		return path + "/key_id"
	}
	return ""
}

func policy(p map[string]any) (refusal.Code, string) {
	for i, a := range list(p["approvers"]) { // approvers < catalog_signers < roots < server_job_keys (JCS)
		ap := obj(a)
		if str(ap["key_id"]) != ids.WebAuthnKeyID(b64(str(ap["credential_id"]))) {
			return refusal.Schema, "/approvers/" + strconv.Itoa(i) + "/key_id"
		}
	}
	for i, k := range list(p["catalog_signers"]) {
		if bad := key(obj(k), "/catalog_signers/"+strconv.Itoa(i), "ed25519"); bad != "" {
			return refusal.Schema, bad
		}
	}
	for i, k := range list(obj(p["roots"])["keys"]) {
		if bad := key(obj(k), "/roots/keys/"+strconv.Itoa(i), "ed25519"); bad != "" {
			return refusal.Schema, bad
		}
	}
	for i, k := range list(p["server_job_keys"]) {
		if bad := key(obj(k), "/server_job_keys/"+strconv.Itoa(i), ""); bad != "" {
			return refusal.Schema, bad
		}
	}
	return refusal.OK, ""
}

// RE2 reports whether pattern is a valid RE2 expression as Go's regexp accepts it (Perl flags).
func RE2(pattern string) bool {
	_, err := regexp.Compile(pattern)
	return err == nil
}

// MatchParam reports whether value matches a parameter pattern the way the executor matches it (Common 5.4.1,
// "anchored automatically"): the whole value against the whole pattern, as ^(?:pattern)$, so an alternation is anchored
// as a whole. A pattern that isn't valid RE2 as written (N104) is an error.
func MatchParam(pattern, value string) (bool, error) {
	if !RE2(pattern) {
		return false, fmt.Errorf("semantic: invalid RE2 pattern %q", pattern)
	}
	re, err := regexp.Compile(`^(?:` + pattern + `)$`)
	if err != nil {
		return false, err
	}
	return re.MatchString(value), nil
}

func jcsLess(a, b string) bool {
	ua, ub := utf16.Encode([]rune(a)), utf16.Encode([]rune(b))
	for i := 0; i < len(ua) && i < len(ub); i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}

func esc(k string) string { return strings.ReplaceAll(strings.ReplaceAll(k, "~", "~0"), "/", "~1") }

func task(p map[string]any) (refusal.Code, string) {
	params := obj(p["params"])
	names := make([]string, 0, len(params))
	for n := range params {
		names = append(names, n)
	}
	sort.Slice(names, func(i, j int) bool { return jcsLess(names[i], names[j]) })
	for _, n := range names { // params < run_as (JCS)
		spec, base := obj(params[n]), "/params/"+esc(n)
		if items := obj(spec["items"]); items != nil {
			if pat, has := items["pattern"]; has && !RE2(str(pat)) {
				return refusal.Schema, base + "/items/pattern"
			}
		}
		if pat, has := spec["pattern"]; has && !RE2(str(pat)) {
			return refusal.Schema, base + "/pattern"
		}
		if bad := defaultMatches(spec, base); bad != "" { // N110: after the patterns it depends on
			return refusal.Schema, bad
		}
	}
	if p["kind"] == "script" && p["risk"] == "read-only" && p["run_as"] != "unprivileged" {
		return refusal.TaskInvalid, "/run_as"
	}
	return refusal.OK, ""
}

// standing: a param constraint's extra pattern (5.10) must be valid RE2 too (N104).
func standing(p map[string]any) (refusal.Code, string) {
	for i, t := range list(p["tasks"]) {
		pc := obj(obj(t)["param_constraints"])
		names := make([]string, 0, len(pc))
		for n := range pc {
			names = append(names, n)
		}
		sort.Slice(names, func(a, b int) bool { return jcsLess(names[a], names[b]) })
		for _, n := range names {
			if pat, has := obj(pc[n])["pattern"]; has && !RE2(str(pat)) {
				return refusal.Schema, "/tasks/" + strconv.Itoa(i) + "/param_constraints/" + esc(n) + "/pattern"
			}
		}
	}
	return refusal.OK, ""
}

// defaultMatches: a string default against pattern, each string_list default item against items.pattern (N110).
func defaultMatches(spec map[string]any, base string) string {
	d, has := spec["default"]
	if !has {
		return ""
	}
	switch spec["type"] {
	case "string":
		if pat, has := spec["pattern"]; has {
			if ok, err := MatchParam(str(pat), str(d)); err != nil || !ok {
				return base + "/default"
			}
		}
	case "string_list":
		if pat, has := obj(spec["items"])["pattern"]; has {
			for i, it := range list(d) {
				if ok, err := MatchParam(str(pat), str(it)); err != nil || !ok {
					return base + "/default/" + strconv.Itoa(i)
				}
			}
		}
	}
	return ""
}

func configItem(p map[string]any) (refusal.Code, string) {
	b := obj(p["body"])
	if p["kind"] == "log_filters" {
		for i, r := range list(b["exclude"]) {
			if !RE2(str(obj(r)["message_regex"])) {
				return refusal.Schema, "/body/exclude/" + strconv.Itoa(i) + "/message_regex"
			}
		}
		for i, r := range list(b["redact"]) {
			if !RE2(str(obj(r)["pattern"])) {
				return refusal.Schema, "/body/redact/" + strconv.Itoa(i) + "/pattern"
			}
		}
		return refusal.OK, ""
	}
	for i, repo := range list(b["internal_repos"]) {
		for j, c := range list(obj(repo)["cidrs"]) {
			if !PrivateCIDR(str(c)) {
				return refusal.Schema, "/body/internal_repos/" + strconv.Itoa(i) + "/cidrs/" + strconv.Itoa(j)
			}
		}
	}
	return refusal.OK, ""
}

var reBits = regexp.MustCompile(`^(0|[1-9][0-9]{0,2})$`)

// PrivateCIDR: canonical network form (no host bits, no zone, prefix length without leading zeros) inside one of
// PrivateNets.
func PrivateCIDR(s string) bool {
	i := strings.LastIndexByte(s, '/')
	if i < 0 || strings.Contains(s, "%") || !reBits.MatchString(s[i+1:]) {
		return false
	}
	a, err := netip.ParseAddr(s[:i])
	if err != nil {
		return false
	}
	n, _ := strconv.Atoi(s[i+1:])
	if n > a.BitLen() {
		return false
	}
	pfx := netip.PrefixFrom(a, n)
	if pfx.Masked().Addr() != a {
		return false
	}
	for _, pn := range PrivateNets {
		if a.Is4() == pn.Addr().Is4() && n >= pn.Bits() && pn.Contains(a) {
			return true
		}
	}
	return false
}

// StructuredSize returns the byte length of the JCS form of a parsed structured result (canon.Parse output), the
// measure of the 256 KiB cap (N103, N108). The executor calls it on the parsed result.json object before signing and
// sets structured_error "too_large" when it is over StructuredCap; the server's Check uses the same function.
func StructuredSize(v canon.Value) (int, error) {
	c, err := canon.Canonical(v)
	if err != nil {
		return 0, err
	}
	return len(c), nil
}

// StructuredMaxDepth: structured sits one level inside the RESULT payload, whose limit is canon.MaxDepth (16), so it may
// be at most 15 containers deep (N112).
const StructuredMaxDepth = canon.MaxDepth - 1

var (
	ErrStructuredDepth = errors.New("semantic: structured nested deeper than 15 containers")
	ErrStructuredSize  = errors.New("semantic: structured over 256 KiB in JCS")
)

// Depth counts nested containers (objects and arrays) as canon does: a scalar is 0, {} or [] is 1.
func Depth(v canon.Value) int {
	d := 0
	switch x := v.(type) {
	case map[string]any:
		for _, e := range x {
			d = max(d, Depth(e))
		}
	case []any:
		for _, e := range x {
			d = max(d, Depth(e))
		}
	default:
		return 0
	}
	return d + 1
}

// CheckStructured is the executor's check of a structured result before signing (N108, N112): depth at most
// StructuredMaxDepth (ErrStructuredDepth), then the JCS size at most StructuredCap (ErrStructuredSize). For a script
// the executor maps ErrStructuredDepth to structured_error "invalid_json" and ErrStructuredSize to "too_large"; for a
// built-in either one to "schema" (Change list v2.25 N112).
func CheckStructured(v canon.Value) error {
	if Depth(v) > StructuredMaxDepth {
		return ErrStructuredDepth
	}
	n, err := StructuredSize(v)
	if err != nil {
		return err
	}
	if n > StructuredCap {
		return ErrStructuredSize
	}
	return nil
}

// rawLowerBound: the fewest raw bytes that decode to s; each U+FFFD stands for at least one raw byte.
func rawLowerBound(s string) int { return len(s) - 2*strings.Count(s, "\uFFFD") }

func result(p map[string]any) (refusal.Code, string) {
	e, o := rawLowerBound(str(p["stderr"])), rawLowerBound(str(p["stdout"]))
	if e+o > OutputCap {
		if o > e {
			return refusal.TooLarge, "/stdout"
		}
		return refusal.TooLarge, "/stderr"
	}
	if st, has := p["structured"]; has {
		if Depth(st) > StructuredMaxDepth { // N112: unreachable from payload bytes (the strict parse refuses first)
			return refusal.NonCanonical, "/structured"
		}
		if n, err := StructuredSize(st); err != nil || n > StructuredCap {
			return refusal.TooLarge, "/structured"
		}
	}
	return refusal.OK, ""
}
