// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package executor

import (
	"path/filepath"
	"testing"

	"mmp/client/executor/store"
	"mmp/common/payload"
)

// TestStableBoot: a clock step moves the platform's boot time by a second; the reported identity doesn't move,
// within a process and across an executor restart in the same boot. A new boot ID gets its own time.
func TestStableBoot(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	plat := payload.Boot{ID: "win-a", Time: 1795124879}
	f := func() payload.Boot { return plat }
	boot := stableBoot(st.DB, f)
	plat.Time-- // W32time stepped the clock back
	if b := boot(); b.Time != 1795124879 {
		t.Fatalf("jitter within the process: %+v", b)
	}
	if b := stableBoot(st.DB, f)(); b.Time != 1795124879 {
		t.Fatalf("jitter across a restart: %+v", b)
	}
	plat = payload.Boot{ID: "win-b", Time: 1795200000}
	if b := stableBoot(st.DB, f)(); b != plat {
		t.Fatalf("new boot: %+v", b)
	}
}
