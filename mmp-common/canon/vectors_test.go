// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package canon

import (
	"encoding/base64"
	"errors"
	"testing"

	"mmp/common/internal/vectors"
)

func class(err error) string {
	for _, c := range []struct {
		e error
		n string
	}{{ErrSyntax, "syntax"}, {ErrDuplicate, "duplicate"}, {ErrNumber, "number"}, {ErrDepth, "depth"}, {ErrUTF8, "utf8"}} {
		if errors.Is(err, c.e) {
			return c.n
		}
	}
	return "other: " + err.Error()
}

func TestVectors(t *testing.T) {
	b64 := base64.RawURLEncoding
	for _, c := range vectors.Load(t, "canon") {
		var in struct {
			JSON string `json:"json_b64"`
		}
		var ex struct {
			Canonical *string `json:"canonical_b64"`
			Error     string
		}
		vectors.Must(t, c.Input, &in)
		vectors.Must(t, c.Expect, &ex)
		src, err := b64.DecodeString(in.JSON)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Canonicalize(src)
		switch {
		case ex.Canonical != nil && err != nil:
			t.Errorf("%s: refused (%v), want %q", c.Name, err, *ex.Canonical)
		case ex.Canonical != nil && b64.EncodeToString(got) != *ex.Canonical:
			t.Errorf("%s: got %q", c.Name, got)
		case ex.Canonical != nil && !IsCanonical(got):
			t.Errorf("%s: output not idempotent", c.Name)
		case ex.Canonical == nil && err == nil:
			t.Errorf("%s: accepted (%q), want %s", c.Name, got, ex.Error)
		case ex.Canonical == nil && class(err) != ex.Error:
			t.Errorf("%s: class %s (%v), want %s", c.Name, class(err), err, ex.Error)
		}
	}
}
