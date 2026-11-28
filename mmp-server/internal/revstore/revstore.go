// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package revstore reads the server's revocation history (LLD Server 4.1): ordinary revocations in trust_objects,
// checkpoint parts in revocation_checkpoints. Delivery (5.5), the checkpoint import (6.1 step 5) and
// mmp-admin export checkpoint all read it here.
package revstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"mmp/common/canon"
	"mmp/common/draft"
	"mmp/common/envelope"
	"mmp/common/payload"
	"mmp/common/refusal"
	"mmp/common/revocation"
	"mmp/server/internal/db"
)

// Part is one stored checkpoint part.
type Part struct {
	Digest        string
	SetID         string
	Part, Parts   int
	Seq, Base     int64
	HeadDigest    string
	Recovery      bool
	Envelope      []byte
	PolicyVersion int64 // 0 = none
}

// StoredSet is a passed checkpoint set, parts in order.
type StoredSet struct {
	ID    string
	Parts []Part
}

// Set is the shape revocation.Delivery and Set.Check take.
func (s *StoredSet) Set() *revocation.Set {
	out := &revocation.Set{ID: s.ID}
	for _, p := range s.Parts {
		out.Parts = append(out.Parts, revocation.Part{Part: p.Part, Parts: p.Parts, Base: p.Base, Seq: p.Seq})
	}
	return out
}

// Last is the set's last part.
func (s *StoredSet) Last() Part { return s.Parts[len(s.Parts)-1] }

// Recorded is the set in the form draft.CheckpointSource carries.
func (s *StoredSet) Recorded() []draft.Recorded {
	var out []draft.Recorded
	for _, p := range s.Parts {
		out = append(out, draft.Recorded{Envelope: p.Envelope, PolicyVersion: p.PolicyVersion})
	}
	return out
}

const partCols = `digest, set_id, part, parts, revocation_seq, checkpoint_base, head_digest, recovery, envelope, COALESCE(policy_version, 0)`

func scanParts(rows *sql.Rows) ([]Part, error) {
	defer rows.Close()
	var out []Part
	for rows.Next() {
		var p Part
		if err := rows.Scan(&p.Digest, &p.SetID, &p.Part, &p.Parts, &p.Seq, &p.Base, &p.HeadDigest, &p.Recovery, &p.Envelope, &p.PolicyVersion); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// SetParts returns the stored parts of a set, in part order.
func SetParts(ctx context.Context, q db.Querier, id string) ([]Part, error) {
	rows, err := q.QueryContext(ctx, "SELECT "+partCols+" FROM revocation_checkpoints WHERE set_id = ? ORDER BY part", id)
	if err != nil {
		return nil, err
	}
	return scanParts(rows)
}

// PassedSets returns the sets that passed the import checks, newest first (5.5: the newest is the one passed last).
func PassedSets(ctx context.Context, q db.Querier) ([]*StoredSet, error) {
	rows, err := q.QueryContext(ctx, `SELECT set_id FROM revocation_checkpoints WHERE passed_at IS NOT NULL
		GROUP BY set_id ORDER BY MAX(passed_at) DESC, set_id DESC`)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	var out []*StoredSet
	for _, id := range ids {
		ps, err := SetParts(ctx, q, id)
		if err != nil {
			return nil, err
		}
		out = append(out, &StoredSet{ID: id, Parts: ps})
	}
	return out, rows.Err()
}

// Newest is the newest passed set, nil before any.
func Newest(ctx context.Context, q db.Querier) (*StoredSet, error) {
	sets, err := PassedSets(ctx, q)
	if err != nil || len(sets) == 0 {
		return nil, err
	}
	return sets[0], nil
}

// Ordinary is one stored ordinary revocation.
type Ordinary struct {
	Seq           int64
	Digest        string
	Envelope      []byte
	PolicyVersion int64
}

// OrdinaryAbove returns the ordinary revocations with seq > after, ascending.
func OrdinaryAbove(ctx context.Context, q db.Querier, after int64) ([]Ordinary, error) {
	rows, err := q.QueryContext(ctx, `SELECT version, digest, envelope, COALESCE(policy_version, 0) FROM trust_objects
		WHERE type = 'REVOCATION' AND version > ? ORDER BY version`, after)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Ordinary
	for rows.Next() {
		var o Ordinary
		if err := rows.Scan(&o.Seq, &o.Digest, &o.Envelope, &o.PolicyVersion); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// Head is the seq and digest the next ordinary revocation links to (HLD R181, R189): the newest stored ordinary
// revocation, or a passed recovery set above it (its head_digest, the recovery head). (0, "") before any.
func Head(ctx context.Context, q db.Querier) (int64, string, error) {
	var seq int64
	var digest string
	err := q.QueryRowContext(ctx, "SELECT version, digest FROM trust_objects WHERE type = 'REVOCATION' ORDER BY version DESC LIMIT 1").Scan(&seq, &digest)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, "", err
	}
	var rs int64
	var rh string
	err = q.QueryRowContext(ctx, `SELECT revocation_seq, head_digest FROM revocation_checkpoints WHERE recovery AND passed_at IS NOT NULL
		ORDER BY revocation_seq DESC LIMIT 1`).Scan(&rs, &rh)
	if err == nil && rs > seq {
		return rs, rh, nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, "", err
	}
	return seq, digest, nil
}

// Chain is the stored POLICY chain, oldest first (every version was verified at import).
func Chain(ctx context.Context, q db.Querier, inst string) ([]*payload.Policy, error) {
	rows, err := q.QueryContext(ctx, "SELECT envelope FROM trust_objects WHERE type = 'POLICY' ORDER BY version")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*payload.Policy
	for rows.Next() {
		var env []byte
		if err := rows.Scan(&env); err != nil {
			return nil, err
		}
		o, code, err := envelope.Open(env, inst)
		if code != refusal.OK {
			return nil, fmt.Errorf("stored POLICY: %s: %v", code, err)
		}
		var p payload.Policy
		if err := canon.Decode(o.PayloadBytes, &p); err != nil {
			return nil, err
		}
		out = append(out, &p)
	}
	return out, rows.Err()
}

// Source is the checkpoint source for a new set (6.1 step 5): the newest passed set that is anchored under the
// stored chain (HLD R184; a set that fails the anchor check is skipped for an older one), and every ordinary
// revocation above its last seq. anchored reports whether a candidate baseline is acceptable; nil accepts the
// newest.
func Source(ctx context.Context, q db.Querier, anchored func(*StoredSet) bool) (draft.CheckpointSource, *StoredSet, error) {
	sets, err := PassedSets(ctx, q)
	if err != nil {
		return draft.CheckpointSource{}, nil, err
	}
	var base *StoredSet
	for _, s := range sets {
		if anchored == nil || anchored(s) {
			base = s
			break
		}
	}
	var src draft.CheckpointSource
	var after int64
	if base != nil {
		src.Baseline, after = base.Recorded(), base.Last().Seq
	}
	ords, err := OrdinaryAbove(ctx, q, after)
	if err != nil {
		return src, nil, err
	}
	for _, o := range ords {
		src.Source = append(src.Source, draft.Recorded{Envelope: o.Envelope, PolicyVersion: o.PolicyVersion})
	}
	return src, base, nil
}

// Delivery returns the envelopes to send a device holding held (LLD Server 5.5, revocation.Delivery), at most limit
// (0: all).
func Delivery(ctx context.Context, q db.Querier, held int64, limit int) ([][]byte, error) {
	newest, err := Newest(ctx, q)
	if err != nil {
		return nil, err
	}
	var set *revocation.Set
	after := held
	if newest != nil {
		set = newest.Set()
		after = max(held, newest.Last().Seq) // Delivery sends only ordinary revocations above both
	}
	ords, err := OrdinaryAbove(ctx, q, after)
	if err != nil {
		return nil, err
	}
	env := map[int64][]byte{}
	var seqs []int64
	for _, o := range ords {
		seqs = append(seqs, o.Seq)
		env[o.Seq] = o.Envelope
	}
	var out [][]byte
	for _, r := range revocation.Delivery(held, set, seqs, limit) {
		if r.Set != "" {
			out = append(out, newest.Parts[r.Part-1].Envelope)
		} else {
			out = append(out, env[r.Seq])
		}
	}
	return out, nil
}
