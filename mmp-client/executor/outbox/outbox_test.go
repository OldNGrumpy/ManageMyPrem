// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package outbox

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	"mmp/client/executor/store"
)

// T47 / D23: only listed items are deleted; rejected items back off and are dead-lettered after 5 attempts, never
// deleted; the byte budget always returns at least one item.
func TestOutbox(t *testing.T) {
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	s.Tx(ctx, func(tx *sql.Tx) error {
		for i := 0; i < 3; i++ {
			if err := Add(tx, "RESULT", []string{"j", "r", "queued"}, make([]byte, 100), 1); err != nil {
				t.Fatal(err)
			}
		}
		return nil
	})
	got, _ := Get(s.DB, 0, 10, 150, 1)
	if len(got.Items) != 1 || got.LastSeq != 1 {
		t.Fatalf("byte budget: %+v", got)
	}
	got, _ = Get(s.DB, 0, 10, 1, 1)
	if len(got.Items) != 1 {
		t.Fatal("at least one item")
	}
	s.Tx(ctx, func(tx *sql.Tx) error {
		del, err := Ack(tx, []int64{2, 99})
		if err != nil || len(del) != 1 || del[0] != 2 {
			t.Fatalf("ack: %v %v", del, err)
		}
		return nil
	})
	for i := 1; i <= MaxAttempts; i++ {
		s.Tx(ctx, func(tx *sql.Tx) error {
			dead, _ := Reject(tx, []int64{1}, "400", int64(i)*100000)
			if (i == MaxAttempts) != (len(dead) == 1) {
				t.Fatalf("attempt %d: dead %v", i, dead)
			}
			return nil
		})
	}
	items, _, rejected, _ := Stats(s.DB)
	if items != 1 || rejected != 1 {
		t.Fatalf("stats: %d pending, %d dead", items, rejected)
	}
	got, _ = Get(s.DB, 0, 10, 1<<20, 1<<40)
	if len(got.Items) != 1 || got.Items[0].OutboxSeq != 3 {
		t.Fatalf("dead item returned or pending one lost: %+v", got)
	}
}

func TestCorruptStateFailsClosed(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "state.db"), []byte("this is not a database, just garbage bytes that are long enough"), 0o600)
	if _, err := store.Open(dir); err == nil {
		t.Fatal("corrupt state opened")
	}
}
