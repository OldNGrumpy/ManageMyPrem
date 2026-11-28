// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package standing

import (
	"strings"
	"testing"

	"mmp/common/payload"
)

func p[T any](v T) *T { return &v }

// 5.10: constraints only narrow; job values are checked against them (Common 8 step 9).
func TestNarrowAndValues(t *testing.T) {
	pat := "[a-z]+"
	specs := map[string]payload.ParamSpec{
		"scope":    {Type: "string", Enum: []string{"security", "all", "packages"}, MaxLen: p(int64(8))},
		"count":    {Type: "int", Min: p(int64(1)), Max: p(int64(5))},
		"packages": {Type: "string_list", MaxItems: p(int64(250)), Items: &payload.ItemsSpec{Type: "string", Pattern: &pat, MaxLen: 128}},
		"force":    {Type: "bool"},
	}
	ok := map[string]payload.Constraint{"scope": {Enum: []string{"security"}}, "count": {Min: p(int64(2)), Max: p(int64(3))},
		"packages": {MaxItems: p(int64(10)), Pattern: p("lib.*")}}
	if err := Narrow(ok, specs); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]map[string]payload.Constraint{
		"unknown parameter":     {"nope": {}},
		"enum widens":           {"scope": {Enum: []string{"security", "everything"}}},
		"max_len widens":        {"scope": {MaxLen: p(int64(9))}},
		"int range widens":      {"count": {Max: p(int64(6))}},
		"min above max":         {"count": {Min: p(int64(4)), Max: p(int64(3))}},
		"pattern on int":        {"count": {Pattern: p("1")}},
		"max_items widens":      {"packages": {MaxItems: p(int64(251))}},
		"item max_len widens":   {"packages": {MaxLen: p(int64(129))}},
		"max_items on a string": {"scope": {MaxItems: p(int64(1))}},
		"bool constrained":      {"force": {Enum: []string{"true"}}},
	} {
		if err := Narrow(c, specs); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	good := map[string]any{"scope": "security", "count": int64(3), "packages": []any{"libssl", "libc"}, "force": true}
	if err := CheckValues(ok, good); err != nil {
		t.Fatal(err)
	}
	for name, v := range map[string]map[string]any{
		"scope":       {"scope": "all"},
		"count low":   {"count": int64(1)},
		"item":        {"packages": []any{"curl"}},
		"items count": {"packages": []any{"liba", "libb", "libc", "libd", "libe", "libf", "libg", "libh", "libi", "libj", "libk"}},
	} {
		if err := CheckValues(ok, v); err == nil || !strings.Contains(err.Error(), "outside the standing approval") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if Day(1_800_000_000) != "2027-01-15" || Day(1_800_000_000+16*3600) != "2027-01-16" {
		t.Fatal("UTC day")
	}
}
