// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package export

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"mmp/common/canon"
	"mmp/common/draft"
	"mmp/common/envelope"
	"mmp/common/ids"
	"mmp/common/payload"
	"mmp/common/refusal"
	"mmp/server/internal/revstore"
)

// PartBudget is the item bytes one checkpoint part may carry, well inside the 1 MiB object limit (Common 13).
var PartBudget = 900 << 10

// Checkpoint drafts a new checkpoint set (LLD Server 6.1 step 5, HLD R163, R189, R194): a new set ID (UUIDv7) and
// the full union up to the newest revocation_seq, in as many parts as PartBudget needs. The chunks are the baseline's
// parts (each counts at its own seq) and the ordinary revocations above it, in seq order; a part ends at the seq of
// its last chunk, so every prefix is complete (the prefix rule). Each part's head_digest is the object digest of the
// ordinary revocation at its seq, or the baseline part's head_digest. One draft per part; each carries the whole
// set and its source (draft.Context.Set, Checkpoint) so mmp-sign checks the set with revocation.VerifySource.
func (x *Exporter) Checkpoint(ctx context.Context, reason string) ([]*draft.Draft, error) {
	c, err := x.context(ctx)
	if err != nil {
		return nil, err
	}
	src, base, err := revstore.Source(ctx, x.DB, nil)
	if err != nil {
		return nil, err
	}
	type chunk struct {
		seq   int64
		head  string
		items []payload.RevItem
	}
	var chunks []chunk
	if base != nil {
		for _, p := range base.Parts {
			_, r, err := open(p.Envelope, x.InstallationID)
			if err != nil {
				return nil, err
			}
			chunks = append(chunks, chunk{p.Seq, p.HeadDigest, r.Items})
		}
	}
	for _, rec := range src.Source {
		o, r, err := open(rec.Envelope, x.InstallationID)
		if err != nil {
			return nil, err
		}
		chunks = append(chunks, chunk{r.RevocationSeq, o.DigestString(), r.Items})
	}
	if len(chunks) == 0 {
		return nil, errors.New("no revocations yet: nothing to checkpoint")
	}
	id := ids.NewUUIDv7()
	var parts []payload.Revocation
	seen := map[string]bool{}
	cur := payload.Revocation{Items: []payload.RevItem{}}
	size := 0
	for i, ch := range chunks {
		for _, it := range ch.items {
			if seen[it.String()] {
				continue
			}
			seen[it.String()] = true
			cur.Items = append(cur.Items, it)
			size += len(it.Kind) + len(it.Ref) + 24
		}
		cur.RevocationSeq, cur.HeadDigest = ch.seq, ch.head
		if size >= PartBudget || i == len(chunks)-1 {
			parts = append(parts, cur)
			cur, size = payload.Revocation{Items: []payload.RevItem{}}, 0
		}
	}
	var set []json.RawMessage
	var prev int64
	for i := range parts {
		p := &parts[i]
		b := prev
		p.Checkpoint, p.CheckpointSet, p.Part, p.Parts, p.CheckpointBase, p.Reason = true, id, int64(i+1), int64(len(parts)), &b, reason
		prev = p.RevocationSeq
		pb, err := canon.Marshal(p)
		if err != nil {
			return nil, err
		}
		set = append(set, pb)
	}
	c.Set, c.Checkpoint = set, &src
	var out []*draft.Draft
	for i := range parts {
		d, err := x.newDraft("REVOCATION", parts[i], c)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, nil
}

// Anchor is the checkpoint_anchor for a POLICY signed in the same round as the set (HLD R184): the parts' object
// digests are known from their payloads before anyone signs (Common 4.2).
func Anchor(inst string, parts []*draft.Draft) (*payload.CheckpointAnchor, error) {
	a := &payload.CheckpointAnchor{}
	for _, d := range parts {
		pb, err := d.PayloadBytes()
		if err != nil {
			return nil, err
		}
		var r payload.Revocation
		if err := canon.Decode(pb, &r); err != nil {
			return nil, err
		}
		a.SetID, a.LastSeq, a.HeadDigest = r.CheckpointSet, r.RevocationSeq, r.HeadDigest
		a.Parts = append(a.Parts, draft.PartDigest(inst, d.Ver, pb))
	}
	return a, nil
}

func open(raw []byte, inst string) (*envelope.Opened, *payload.Revocation, error) {
	o, code, err := envelope.Open(raw, inst)
	if code != refusal.OK {
		return nil, nil, fmt.Errorf("stored revocation: %s: %v", code, err)
	}
	var r payload.Revocation
	if err := canon.Decode(o.PayloadBytes, &r); err != nil {
		return nil, nil, err
	}
	return o, &r, nil
}
