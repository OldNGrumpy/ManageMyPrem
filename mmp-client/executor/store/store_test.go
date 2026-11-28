// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package store

import (
	"errors"
	"strconv"
	"testing"
)

// TestRollbackCompatibility (5.7, R137): a database at schema 1 is expanded to this version without raising
// min_reader_version; a database a later binary wrote (schema 9) still opens while its min_reader_version allows
// this binary, and is refused as corrupt (W_STATE_CORRUPT) once a contracting migration raised it past us.
func TestRollbackCompatibility(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	SetMeta(s.DB, "schema_version", "1")
	s.DB.Exec("DROP TABLE staged_artifacts")
	s.DB.Exec("DROP TABLE standing_usage")
	s.Close()
	if s, err = Open(dir); err != nil {
		t.Fatal(err)
	}
	if v, _ := Meta(s.DB, "schema_version"); v != strconv.Itoa(SchemaVersion) {
		t.Fatalf("schema_version %s", v)
	}
	if v, _ := Meta(s.DB, "min_reader_version"); v != "1" {
		t.Fatalf("min_reader_version %s after an expanding migration", v)
	}
	if _, err := s.DB.Exec("INSERT INTO staged_artifacts (job_id, path, sha256, size, staged_at) VALUES ('j', 'p', 's', 1, 1)"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.Exec("INSERT INTO standing_usage (standing_id, day, count) VALUES ('s', '2027-01-15', 1)"); err != nil {
		t.Fatal(err)
	}
	if err := s.Contract(); err != nil {
		t.Fatal(err)
	}
	SetMeta(s.DB, "schema_version", "9")
	SetMeta(s.DB, "min_reader_version", "2")
	s.Close()
	if s, err = Open(dir); err != nil {
		t.Fatalf("newer schema readable by this version: %v", err)
	}
	if v, _ := Meta(s.DB, "schema_version"); v != "9" {
		t.Fatalf("a newer schema_version was lowered to %s", v)
	}
	SetMeta(s.DB, "min_reader_version", strconv.Itoa(SchemaVersion+1))
	s.Close()
	if _, err := Open(dir); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("min_reader_version above this version: %v", err)
	}
}

// N232: the journal entry of a finished wua.install carries its install outcome (job_outcomes, schema v4).
func TestJournalOutcome(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.DB.Exec(`INSERT INTO jobs (job_id, job_digest, run_id, task_digest, envelope, not_before, not_after, state, received_at)
		VALUES ('a', 'sha256:a', 'r', 'sha256:t', x'00', 1, 2, 'finished', 1), ('b', 'sha256:b', 'r2', 'sha256:t', x'00', 1, 2, 'finished', 1)`); err != nil {
		t.Fatal(err)
	}
	s.DB.Exec("INSERT INTO job_outcomes (job_id, outcome) VALUES ('a', 'nothing_to_do')")
	if e, ok := Journal(s.DB, "a"); !ok || e.Outcome != "nothing_to_do" || e.State != "finished" {
		t.Errorf("a: %+v %v", e, ok)
	}
	if e, ok := Journal(s.DB, "b"); !ok || e.Outcome != "" || e.Digest != "sha256:b" {
		t.Errorf("b: %+v %v", e, ok)
	}
	if _, ok := Journal(s.DB, "c"); ok {
		t.Error("unknown job in the journal")
	}
}
