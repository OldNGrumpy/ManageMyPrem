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

// RenewOverlap is how long before the old approval ends its renewal starts, so the hand-over (which waits until the
// renewal is active and valid) happens before the old one ends.
const RenewOverlap = 24 * time.Hour

// RenewDates are the dates of the renewal of an approval valid oldFrom..oldUntil, made at now: it starts at the
// later of now and RenewOverlap before the old end (an approval that has ended renews from now) and is as long as
// the old one (oldUntil - oldFrom, itself at most MaxValidDays), or days days when days > 0. The overlap is at most
// half the length, so even a very short approval gets a renewal that ends later than it. The length of a renewal
// never exceeds the signed-contract maximum, since the old length and days both don't.
func RenewDates(oldFrom, oldUntil, now, days int64) (from, until int64) {
	length := oldUntil - oldFrom
	if days > 0 {
		length = days * 86400
	}
	overlap := min(int64(RenewOverlap/time.Second), length/2)
	from = max(now, oldUntil-overlap)
	return from, from + length
}

// Renew creates the replacement of a standing approval for approvers to sign: a new pending standing approval with
// the old one's tasks, parameter constraints, devices, classes, windows and quota, and the purpose
// "<purpose> (renewal of <short ID>)". Its dates are RenewDates: valid_from the later of now and 24 hours before the
// old end, and always the old approval's full length (or days days). The 90-day maximum of a standing approval is a
// rule of the signed contract (mmp-common standing.MaxValidity); a renewal keeps within it because it is no longer
// than the original, and is never moved by capping. The link renews -> old ID is stored; the audit row is
// standing.renew.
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
	from, until := RenewDates(old.SA.ValidFrom, old.SA.ValidUntil, s.now().Unix(), days)
	if until-from > MaxValidDays*86400 || until <= old.SA.ValidFrom {
		return nil, nil, fmt.Errorf("%w: its length is out of range", ErrNotRenewable)
	}
	var warnings []string
	sa := old.SA
	sa.StandingID, sa.ValidFrom, sa.ValidUntil = "", from, until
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

// Successor is the newest renewal of the approval that isn't revoked, nil when there is none. Its stored state says
// whether the renewal is pending (waiting for signatures) or active.
func Successor(ctx context.Context, q db.Querier, id string) (*Row, error) {
	r, err := scanRow(q.QueryRowContext(ctx, "SELECT "+cols+" FROM standing_approvals WHERE renews = ? AND state <> 'revoked' ORDER BY created_at DESC LIMIT 1", id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return r, err
}
