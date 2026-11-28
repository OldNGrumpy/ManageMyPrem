// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package schema validates signed payloads against the per-type schemas of LLD Common 5.x (required and
// conditional members, types, ranges, patterns, enums, array limits) and the built-in result schemas of 5.14.
//
// A failure is E_SCHEMA with the JSON pointer (RFC 6901) of the first failing member. "First" is fixed, so that
// every implementation reports the same path (vector set `schema`):
//   - an object's members are visited in JCS order (UTF-16 code units) over the union of the members present and
//     the members the schema declares: unknown → fail; required but absent → fail; present although a
//     conditional rule forbids it → fail; present → its value, depth first;
//   - then the object's cross-member rules, in their listed order;
//   - an array: type, length, each item in order, then uniqueness (the later duplicate);
//   - a map: type, size, then each key in JCS order (the key, then its value).
//
// The strict parse and the canonical check stay with package canon and envelope (E_NONCANONICAL).
package schema

import (
	"encoding/base64"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// checker reports the path of the first failure, or ok.
type checker interface {
	check(v any, p string) (bad string, ok bool)
}

func fail(p string) (string, bool) { return p, false }

var pass = func() (string, bool) { return "", true }

func esc(k string) string { return strings.ReplaceAll(strings.ReplaceAll(k, "~", "~0"), "/", "~1") }

func jcsLess(a, b string) bool {
	ua, ub := utf16.Encode([]rune(a)), utf16.Encode([]rune(b))
	for i := 0; i < len(ua) && i < len(ub); i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}

func sortedKeys(m map[string]bool) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Slice(ks, func(i, j int) bool { return jcsLess(ks[i], ks[j]) })
	return ks
}

// ---- scalars

type anyT struct{}

func (anyT) check(any, string) (string, bool) { return pass() }

type anyObj struct{}

func (anyObj) check(v any, p string) (string, bool) {
	if _, ok := v.(map[string]any); !ok {
		return fail(p)
	}
	return pass()
}

type intT struct {
	lo, hi       int64
	hasLo, hasHi bool
	choices      []int64
}

func (t intT) check(v any, p string) (string, bool) {
	n, ok := v.(int64)
	if !ok || t.hasLo && n < t.lo || t.hasHi && n > t.hi {
		return fail(p)
	}
	if t.choices != nil {
		for _, c := range t.choices {
			if c == n {
				return pass()
			}
		}
		return fail(p)
	}
	return pass()
}

func anyInt() intT              { return intT{} }
func atLeast(lo int64) intT     { return intT{lo: lo, hasLo: true} }
func between(lo, hi int64) intT { return intT{lo: lo, hi: hi, hasLo: true, hasHi: true} }

type boolT struct{}

func (boolT) check(v any, p string) (string, bool) {
	if _, ok := v.(bool); !ok {
		return fail(p)
	}
	return pass()
}

type constT struct{ want any }

func (c constT) check(v any, p string) (string, bool) {
	if !same(v, c.want) {
		return fail(p)
	}
	return pass()
}

type strT struct {
	re       *regexp.Regexp
	enum     []string
	minLen   int
	maxLen   int // code points; 0 = no limit
	maxBytes int // UTF-8 bytes; 0 = no limit
	forbid   string
}

func (s strT) check(v any, p string) (string, bool) {
	x, ok := v.(string)
	if !ok {
		return fail(p)
	}
	n := utf8.RuneCountInString(x)
	if n < s.minLen || s.maxLen > 0 && n > s.maxLen || s.maxBytes > 0 && len(x) > s.maxBytes {
		return fail(p)
	}
	if s.re != nil && !s.re.MatchString(x) {
		return fail(p)
	}
	if s.enum != nil && !contains(s.enum, x) {
		return fail(p)
	}
	if s.forbid != "" && strings.ContainsAny(x, s.forbid) {
		return fail(p)
	}
	return pass()
}

func contains(list []string, x string) bool {
	for _, e := range list {
		if e == x {
			return true
		}
	}
	return false
}

func pat(expr string) strT     { return strT{re: regexp.MustCompile(`^(?:` + expr + `)$`)} }
func enum(vals ...string) strT { return strT{enum: vals} }
func nonEmpty() strT           { return strT{minLen: 1} }

var b64url = base64.RawURLEncoding.Strict()

// b64T: base64url without padding, zero trailing bits (Common 3); n = exact decoded length (0: at least one byte).
type b64T struct{ n int }

func (b b64T) check(v any, p string) (string, bool) {
	x, ok := v.(string)
	if !ok {
		return fail(p)
	}
	raw, err := b64url.DecodeString(x)
	if err != nil || len(raw) < 1 || b.n > 0 && len(raw) != b.n {
		return fail(p)
	}
	return pass()
}

type nullable struct{ inner checker }

func (n nullable) check(v any, p string) (string, bool) {
	if v == nil {
		return pass()
	}
	return n.inner.check(v, p)
}

// ---- containers

type arr struct {
	item     checker
	min, max int // max 0 = no limit
	unique   bool
}

func (a arr) check(v any, p string) (string, bool) {
	xs, ok := v.([]any)
	if !ok || len(xs) < a.min || a.max > 0 && len(xs) > a.max {
		return fail(p)
	}
	for i, x := range xs {
		if bad, ok := a.item.check(x, p+"/"+strconv.Itoa(i)); !ok {
			return bad, false
		}
	}
	if a.unique {
		for i := range xs {
			for j := 0; j < i; j++ {
				if reflect.DeepEqual(xs[i], xs[j]) {
					return fail(p + "/" + strconv.Itoa(i))
				}
			}
		}
	}
	return pass()
}

type mapT struct {
	key, val checker
	min, max int // max 0 = no limit
}

func (m mapT) check(v any, p string) (string, bool) {
	o, ok := v.(map[string]any)
	if !ok || len(o) < m.min || m.max > 0 && len(o) > m.max {
		return fail(p)
	}
	names := map[string]bool{}
	for k := range o {
		names[k] = true
	}
	for _, k := range sortedKeys(names) {
		kp := p + "/" + esc(k)
		if bad, ok := m.key.check(k, kp); !ok {
			return bad, false
		}
		if bad, ok := m.val.check(o[k], kp); !ok {
			return bad, false
		}
	}
	return pass()
}

type presence int

const (
	optional presence = iota
	required
	forbidden
)

// member: presence (fixed, or depending on the object) and schema (fixed, or depending on the object).
type member struct {
	pres func(o map[string]any) presence
	sch  checker
	dyn  func(o map[string]any) checker
}

// rule returns the failing path, or ok. It runs only after every member passed, so member types hold.
type rule func(o map[string]any, p string) (string, bool)

type obj struct {
	members map[string]member
	rules   []rule
}

func (s obj) check(v any, p string) (string, bool) {
	o, ok := v.(map[string]any)
	if !ok {
		return fail(p)
	}
	names := map[string]bool{}
	for k := range o {
		names[k] = true
	}
	for k := range s.members {
		names[k] = true
	}
	for _, k := range sortedKeys(names) {
		kp := p + "/" + esc(k)
		m, known := s.members[k]
		if !known {
			return fail(kp)
		}
		pr := m.pres(o)
		val, present := o[k]
		switch {
		case !present && pr == required:
			return fail(kp)
		case !present:
			continue
		case pr == forbidden:
			return fail(kp)
		}
		sch := m.sch
		if m.dyn != nil {
			sch = m.dyn(o)
		}
		if bad, ok := sch.check(val, kp); !ok {
			return bad, false
		}
	}
	for _, r := range s.rules {
		if bad, ok := r(o, p); !ok {
			return bad, false
		}
	}
	return pass()
}

// ---- member helpers

func always(pr presence) func(map[string]any) presence {
	return func(map[string]any) presence { return pr }
}

func req(c checker) member { return member{pres: always(required), sch: c} }
func opt(c checker) member { return member{pres: always(optional), sch: c} }

// cond: present as yes when f holds, else as no.
func cond(f func(map[string]any) bool, yes, no presence, c checker) member {
	return member{pres: func(o map[string]any) presence {
		if f(o) {
			return yes
		}
		return no
	}, sch: c}
}

// only: required when f holds, forbidden otherwise.
func only(f func(map[string]any) bool, c checker) member { return cond(f, required, forbidden, c) }

// onlyOpt: optional when f holds, forbidden otherwise.
func onlyOpt(f func(map[string]any) bool, c checker) member { return cond(f, optional, forbidden, c) }

// same is JSON equality of two scalars; containers never compare equal (and never panic).
func same(a, b any) bool {
	ta, tb := reflect.TypeOf(a), reflect.TypeOf(b)
	if ta != tb {
		return false
	}
	if ta == nil {
		return true
	}
	return ta.Comparable() && a == b
}

func is(member string, val any) func(map[string]any) bool {
	return func(o map[string]any) bool { return same(o[member], val) }
}

func isNot(member string, val any) func(map[string]any) bool {
	return func(o map[string]any) bool { return !same(o[member], val) }
}

func num(o map[string]any, k string) int64 { n, _ := o[k].(int64); return n }

// less: o[a] < o[b] (orEqual: <=); the failing path is b.
func less(a, b string, orEqual bool) rule {
	return func(o map[string]any, p string) (string, bool) {
		x, y := num(o, a), num(o, b)
		if x < y || orEqual && x == y {
			return pass()
		}
		return fail(p + "/" + b)
	}
}
