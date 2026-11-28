// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package collect

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"mmp/client/executor/outbox"
	"mmp/client/executor/sign"
	"mmp/client/executor/store"
	"mmp/client/platform"
	"mmp/common/envelope"
	"mmp/common/ids"
	"mmp/common/refusal"
	"mmp/common/schema"
)

// TestNewBootCollection: in a new boot the collectors queue an INVENTORY and a HEALTH at once (R165), each passing
// its Common 5.13 schema with its own seq, and record the boot; the next start in the same boot doesn't.
func TestNewBootCollection(t *testing.T) {
	inst := ids.NewUUIDv7()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	key, err := sign.LoadOrCreate(filepath.Join(dir, "executor.key"), inst)
	if err != nil {
		t.Fatal(err)
	}
	store.SetMeta(st.DB, "device_id", ids.NewUUIDv7())
	run := func() {
		ctx, cancel := context.WithCancel(context.Background())
		c := &Collector{Store: st, Key: key, Now: platform.Now, Boot: platform.Boot}
		go c.Run(ctx)
		time.Sleep(3 * time.Second)
		cancel()
	}
	run()
	got, err := outbox.Get(st.DB, 0, 100, 0, time.Now().Unix()+1)
	if err != nil {
		t.Fatal(err)
	}
	types := map[string]int{}
	for _, it := range got.Items {
		o, code, err := envelope.Open(it.Envelope, inst)
		if code != refusal.OK {
			t.Fatal(err)
		}
		if code, path, err := schema.Validate(o.Env.Type, o.PayloadBytes); code != refusal.OK {
			t.Fatalf("%s: %s %s %v\n%s", o.Env.Type, code, path, err, o.PayloadBytes)
		}
		types[o.Env.Type]++
	}
	if types["HEALTH"] != 1 || types["INVENTORY"] != 1 {
		t.Fatalf("outbox: %v", types)
	}
	if b, _ := store.Meta(st.DB, "last_boot_id"); b != platform.Boot().ID {
		t.Fatalf("last_boot_id %q", b)
	}
	run()
	got, _ = outbox.Get(st.DB, 0, 100, 0, time.Now().Unix()+1)
	if len(got.Items) != 2 {
		t.Fatalf("same boot: %d items", len(got.Items))
	}
}
