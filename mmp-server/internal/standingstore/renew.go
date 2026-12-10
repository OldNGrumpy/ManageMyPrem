// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package standingstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"
	"unicode/utf8"

	"mmp/server/internal/db"
)

// MaxValidDays is the longest a standing approval may be valid (Common 5.10: valid_until at most 90 days after
// valid_from).
const MaxValidDays = 90

// ErrNotRenewable: the approval can't be renewed (it is revoked, or still waiting for its signatures).
var ErrNotRenewable = errors.New("standingstore: this standing approval can't be renewed")

// RenewalExistsError: the approval already has a renewal that isn't revoked.
type RenewalExistsError struct{ Old, Existing string }

func (e *RenewalExistsError) Error() string {
	return fmt.Sprintf("standingstore: %s already has a renewal, %s (revoke it first to make another)", e.Old, e.Existing)
}

// ShortID is the first 8 characters of a standing ID, as the purpose of a renewal names its predecessor.
func ShortID(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

var renewalSuffix = regexp.MustCompile(` \(renewal of [0-9a-f-]{1,36}\)$`)

// RenewalPurpose is the purpose of the renewal of the approval with this ID and purpose: the old purpose, without
// the "(renewal of …)" of an earlier renewal, and " (renewal of <short ID>)". It is cut to 255 characters.
func RenewalPurpose(id, purpose string) string {
	suffix := " (renewal of " + ShortID(id) + ")"
	base := renewalSuffix.ReplaceAllString(purpose, "")
	if room := 255 - utf8.RuneCountInString(suffix); utf8.RuneCountInString(base) > room {
		base = string([]rune(base)[:room-1]) + "…"
	}
	return base + suffix
}

// Renew creates the replacement of a standing approval for approvers to sign: a new pending standing approval with
// the old one's tasks, parameter constraints, devices, classes, windows and quota, the purpose
// "<purpose> (renewal of <short ID>)", valid_from now (so it overlaps the old one: no gap) and valid_until the old
// valid_until plus the old approval's length, or plus days when days > 0 (an expired approval counts from now). The
// result never ends later than 90 days after valid_from (capped, with a warning) and must end later than the old
// one. The link renews -> old ID is stored; the audit row is standing.renew.
//
// An active (also not yet valid or expired) approval can be renewed once: one that is pending (not signed yet) or
// revoked can't, nor one that has a renewal that isn't revoked.
func (s *Store) Renew(ctx context.Context, oldID, by string, days int64) (*Row, []string, error) {
	if days < 0 || days > MaxValidDays {
		return nil, nil, fmt.Errorf("standingstore: days is 1 to %d", MaxValidDays)
	}
	old, err := Get(ctx, s.DB, oldID)
	if err != nil {
		return nil, nil, err
	}
	var revoked int
	s.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM revoked WHERE kind = 'standing_id' AND ref = ?", oldID).Scan(&revoked)
	switch {
	case old.State == "revoked" || revoked > 0:
		return nil, nil, fmt.Errorf("%w: it is revoked", ErrNotRenewable)
	case old.State != "active":
		return nil, nil, fmt.Errorf("%w: it is %s (nothing to renew until its approvers have signed it)", ErrNotRenewable, old.State)
	}
	now := s.now().Unix()
	length := old.SA.ValidUntil - old.SA.ValidFrom
	if days > 0 {
		length = days * 86400
	}
	until := max(old.SA.ValidUntil, now) + length
	var warnings []string
	if limit := now + MaxValidDays*86400; until > limit {
		until = limit
		warnings = append(warnings, fmt.Sprintf("the renewal is cut to %d days from now, the longest a standing approval may be valid", MaxValidDays))
	}
	if until <= old.SA.ValidUntil {
		return nil, nil, fmt.Errorf("%w: it already runs until %s, as far as a renewal made now can reach (%d days from now)", ErrNotRenewable,
			utcTime(old.SA.ValidUntil), MaxValidDays)
	}
	sa := old.SA
	sa.StandingID, sa.ValidFrom, sa.ValidUntil = "", now, until
	sa.Purpose = RenewalPurpose(oldID, old.SA.Purpose)
	// A copy of every slice and map the new payload shares with the old row, so the two can't change each other.
	sa.Tasks = slices.Clone(sa.Tasks)
	sa.DeviceClasses, sa.DeviceIDs, sa.WindowIDs = slices.Clone(sa.DeviceClasses), slices.Clone(sa.DeviceIDs), slices.Clone(sa.WindowIDs)
	r, w, err := s.create(ctx, sa, by, oldID)
	if err != nil {
		return nil, nil, err
	}
	return r, append(warnings, w...), nil
}

func utcTime(t int64) string { return time.Unix(t, 0).UTC().Format("2006-01-02 15:04 UTC") }

// Successor is the newest renewal of the approval that isn't revoked, nil when there is none. Its stored state says
// whether the renewal is pending (waiting for signatures) or active.
func Successor(ctx context.Context, q db.Querier, id string) (*Row, error) {
	r, err := scanRow(q.QueryRowContext(ctx, "SELECT "+cols+" FROM standing_approvals WHERE renews = ? AND state <> 'revoked' ORDER BY created_at DESC LIMIT 1", id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return r, err
}
