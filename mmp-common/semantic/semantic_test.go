// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package semantic

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"mmp/common/canon"
	"mmp/common/internal/vectors"
	"mmp/common/refusal"
	"mmp/common/schema"
)

// fill sets the member at a JSON pointer to text repeated n times (the vector set's "fill" directive).
func fill(t *testing.T, v any, ptr, text string, n int) {
	parts := strings.Split(ptr, "/")[1:]
	cur := v
	for i, raw := range parts {
		k := strings.ReplaceAll(strings.ReplaceAll(raw, "~1", "/"), "~0", "~")
		last := i == len(parts)-1
		switch c := cur.(type) {
		case map[string]any:
			if last {
				c[k] = strings.Repeat(text, n)
				return
			}
			cur = c[k]
		case []any:
			idx, err := strconv.Atoi(k)
			if err != nil || idx >= len(c) {
				t.Fatalf("fill %s: bad index", ptr)
			}
			if last {
				c[idx] = strings.Repeat(text, n)
				return
			}
			cur = c[idx]
		default:
			t.Fatalf("fill %s: not a container", ptr)
		}
	}
}

// nest wraps the member at a JSON pointer in n arrays (the vector set's "nest" directive).
func nest(t *testing.T, v any, ptr string, n int) {
	parts := strings.Split(ptr, "/")[1:]
	cur := v
	for _, raw := range parts[:len(parts)-1] {
		k := strings.ReplaceAll(strings.ReplaceAll(raw, "~1", "/"), "~0", "~")
		switch c := cur.(type) {
		case map[string]any:
			cur = c[k]
		case []any:
			i, _ := strconv.Atoi(k)
			cur = c[i]
		}
	}
	m, ok := cur.(map[string]any)
	if !ok {
		t.Fatalf("nest %s: parent isn't an object", ptr)
	}
	k := strings.ReplaceAll(strings.ReplaceAll(parts[len(parts)-1], "~1", "/"), "~0", "~")
	x := m[k]
	for i := 0; i < n; i++ {
		x = []any{x}
	}
	m[k] = x
}

// TestVectors runs the `semantic` set (ContractVectors/python/semgen.py, reference ref.semantic_check).
func TestVectors(t *testing.T) {
	for _, c := range vectors.Load(t, "semantic") {
		var in struct {
			Type    string                     `json:"type"`
			Payload json.RawMessage            `json:"payload"`
			Fill    map[string]json.RawMessage `json:"fill"`
			Nest    map[string]int             `json:"nest"`
			Via     string                     `json:"via"`
		}
		var want struct {
			Code refusal.Code `json:"code"`
			Path string       `json:"path"`
		}
		vectors.Must(t, c.Input, &in)
		vectors.Must(t, c.Expect, &want)
		if in.Via == "validate" {
			if code, path, _ := Validate(in.Type, in.Payload); code != want.Code || path != want.Path {
				t.Errorf("%s: got %q %q, want %q %q", c.Name, code, path, want.Code, want.Path)
			}
			continue
		}
		v, err := canon.Parse(in.Payload)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		for ptr, raw := range in.Fill {
			var f []any
			vectors.Must(t, raw, &f)
			fill(t, v, ptr, f[0].(string), int(f[1].(float64)))
		}
		for ptr, n := range in.Nest {
			nest(t, v, ptr, n)
		}
		if code, path := schema.ValidateValue(in.Type, v); code != refusal.OK {
			t.Fatalf("%s: payload fails the schema at %q", c.Name, path)
		}
		if code, path := Check(in.Type, v); code != want.Code || path != want.Path {
			t.Errorf("%s: got %q %q, want %q %q", c.Name, code, path, want.Code, want.Path)
		}
	}
}

func TestValidate(t *testing.T) {
	ok := `{"device_id":"0193f0a2-0000-7000-8000-000000000001","issued_at":1,"job_ids":["0193f0a2-0000-7000-8000-000000000064"]}`
	if code, _, err := Validate("CANCEL", []byte(ok)); code != refusal.OK {
		t.Fatal(err)
	}
	if code, path, _ := Validate("CANCEL", []byte(`{"x":1}`)); code != refusal.Schema || path != "/device_id" {
		t.Fatalf("schema first: %s %q", code, path)
	}
	if code, _, _ := Validate("CANCEL", []byte(`{"a":1,"a":2}`)); code != refusal.NonCanonical {
		t.Fatalf("strict parse: %s", code)
	}
}

// StructuredSize is the JCS length (N108): whitespace, member order and escapes the canonical form drops don't count.
func TestStructuredSize(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want int
	}{
		{`{}`, 2},
		{` { "b" : 1 , "a" : [ true , null ] } `, len(`{"a":[true,null],"b":1}`)},
		{`{"s":"é\/\u0008"}`, len(`{"s":"é/\b"}`)},
		{`{"s":"\u0001"}`, len(`{"s":"\u0001"}`)},
	} {
		v, err := canon.Parse([]byte(tc.raw))
		if err != nil {
			t.Fatal(err)
		}
		if n, err := StructuredSize(v); err != nil || n != tc.want {
			t.Errorf("%s: got %d %v, want %d", tc.raw, n, err, tc.want)
		}
	}
}

// MatchParam: the whole value against the whole pattern (N110), and only patterns valid as written (N104).
func TestMatchParam(t *testing.T) {
	for _, tc := range []struct {
		pattern, value string
		want, err      bool
	}{
		{"[0-9]+", "12", true, false},
		{"[0-9]+", "12a", false, false},
		{"a|b", "ab", false, false},
		{"a|b", "a", true, false},
		{"x$", "x\n", false, false},
		{"", "", true, false},
		{"a)|(b", "a", false, true}, // valid only once wrapped in ^(?:…)$
		{"(?=a)", "a", false, true},
	} {
		got, err := MatchParam(tc.pattern, tc.value)
		if got != tc.want || (err != nil) != tc.err {
			t.Errorf("MatchParam(%q, %q) = %v, %v", tc.pattern, tc.value, got, err)
		}
	}
}

// CheckStructured: depth at most 15 first (N112), then the JCS size (N108).
func TestCheckStructured(t *testing.T) {
	deep := func(n int) any {
		var v any = "x"
		for i := 0; i < n; i++ {
			v = map[string]any{"a": v}
		}
		return v
	}
	if err := CheckStructured(deep(15)); err != nil {
		t.Fatalf("depth 15: %v", err)
	}
	if err := CheckStructured(deep(16)); err != ErrStructuredDepth {
		t.Fatalf("depth 16: %v", err)
	}
	big := map[string]any{"d": strings.Repeat("x", StructuredCap)}
	if err := CheckStructured(big); err != ErrStructuredSize {
		t.Fatalf("size: %v", err)
	}
	if err := CheckStructured(map[string]any{"d": strings.Repeat("x", StructuredCap), "e": deep(15)}); err != ErrStructuredDepth {
		t.Fatalf("depth before size: %v", err)
	}
	if Depth("x") != 0 || Depth(map[string]any{}) != 1 || Depth([]any{[]any{}}) != 2 {
		t.Fatal("Depth")
	}
}
