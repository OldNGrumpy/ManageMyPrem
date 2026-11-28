// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package standing holds the STANDING_APPROVAL rules shared by the executor (Common 8.1, mode standing), the server
// (LLD Server 7.6: drafts, signatures, job creation) and mmp-approve (the request it shows and signs):
//   - Verify: the envelope (4.5) with its WebAuthn entries (6.2); only distinct valid approvers with the standing
//     role count, against the threshold of 4.3: 1 in simple mode, 2 distinct approvers (users) in hardened mode;
//   - Covers / Entry: the device and the task it covers;
//   - CheckValues: a job's final parameter values against the constraints (step 9);
//   - Narrow: the constraints only narrow the task's specs (5.10), checked before anyone signs.
//
// The per-device daily quota counts by UTC day (Day): the executor counts at task start (D13), the server counts the
// jobs it creates by the UTC day of not_before (N278).
package standing

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"time"

	"mmp/common/canon"
	"mmp/common/envelope"
	"mmp/common/payload"
	"mmp/common/refusal"
	"mmp/common/semantic"
)

// MaxValidity is the longest validity of a standing approval (5.10, N63).
const MaxValidity = 90 * 86400

// Threshold is the number of distinct approvers a STANDING_APPROVAL needs (Common 4.3).
func Threshold(pol *payload.Policy) int {
	if pol != nil && pol.Mode == "hardened" {
		return 2
	}
	return 1
}

// Verified is a STANDING_APPROVAL that passed 4.5 and its threshold.
type Verified struct {
	SA      payload.StandingApproval
	Digest  string
	Users   []string // distinct approvers (user IDs) with a valid entry
	Keys    []string // their valid key IDs
	Entries []envelope.WebAuthnEntry
	Opened  *envelope.Opened
}

// Check is Verify without the threshold: the envelope, its schema and semantic checks and every WebAuthn entry.
// The server uses it while signatures are still being collected.
func Check(raw []byte, installation string, pol *payload.Policy, counters map[string]uint32) (*Verified, refusal.Code, error) {
	o, code, err := envelope.Open(raw, installation)
	if code != refusal.OK {
		return nil, code, err
	}
	if o.Env.Type != "STANDING_APPROVAL" {
		return nil, refusal.Envelope, fmt.Errorf("standing: a %s, not a STANDING_APPROVAL", o.Env.Type)
	}
	v := &Verified{Digest: o.DigestString(), Opened: o}
	if code, path, err := o.DecodeChecked(&v.SA); code != refusal.OK {
		return nil, code, fmt.Errorf("standing: %v (%s)", err, path)
	}
	pv, _ := canon.Parse(o.PayloadBytes)
	if code, path := semantic.Check("STANDING_APPROVAL", pv); code != refusal.OK {
		return nil, code, fmt.Errorf("standing: semantic check at %s", path)
	}
	if pol == nil {
		return nil, refusal.SigThreshold, errors.New("standing: no policy")
	}
	out := o.VerifyWebAuthn(pol.Approvers, pol.ApprovalRules.WebAuthn(), counters)
	if out.Code != refusal.OK {
		return nil, out.Code, out.Err
	}
	v.Entries = out.Entries
	users := map[string]bool{}
	for _, e := range out.Entries {
		if e.Code == refusal.OK {
			users[e.Result.UserID] = true
			v.Keys = append(v.Keys, e.Result.KeyID)
		}
	}
	for u := range users {
		v.Users = append(v.Users, u)
	}
	sort.Strings(v.Users)
	sort.Strings(v.Keys)
	return v, refusal.OK, nil
}

// Verify is Check plus the threshold (4.5 step 5): too few distinct approvers is E_SIG_THRESHOLD.
func Verify(raw []byte, installation string, pol *payload.Policy, counters map[string]uint32) (*Verified, refusal.Code, error) {
	v, code, err := Check(raw, installation, pol, counters)
	if code != refusal.OK {
		return nil, code, err
	}
	if n := len(v.Users); n < Threshold(pol) {
		return nil, refusal.SigThreshold, fmt.Errorf("standing: %d valid approver(s), %s mode needs %d", n, pol.Mode, Threshold(pol))
	}
	return v, refusal.OK, nil
}

// Covers reports whether the standing approval names the device or one of its classes.
func Covers(sa *payload.StandingApproval, deviceID string, classes []string) bool {
	if slices.Contains(sa.DeviceIDs, deviceID) {
		return true
	}
	for _, c := range classes {
		if slices.Contains(sa.DeviceClasses, c) {
			return true
		}
	}
	return false
}

// Entry is the standing approval's entry for the task: same task_id and, when digests are listed, one of them.
func Entry(sa *payload.StandingApproval, taskID, taskDigest string) (*payload.StandingTask, bool) {
	for i := range sa.Tasks {
		t := &sa.Tasks[i]
		if t.TaskID == taskID && (len(t.TaskDigests) == 0 || slices.Contains(t.TaskDigests, taskDigest)) {
			return t, true
		}
	}
	return nil, false
}

// Day is the quota day of a time: its UTC date.
func Day(t int64) string { return time.Unix(t, 0).UTC().Format("2006-01-02") }

// CheckValues checks final parameter values (canon: string, int64, bool, []any of string; defaults applied)
// against the constraints. A constraint on a parameter without a value is met (nothing runs with it).
func CheckValues(cs map[string]payload.Constraint, params map[string]any) error {
	names := make([]string, 0, len(cs))
	for n := range cs {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		v, has := params[n]
		if !has {
			continue
		}
		if err := value(cs[n], v); err != nil {
			return fmt.Errorf("parameter %q outside the standing approval: %w", n, err)
		}
	}
	return nil
}

func str(c payload.Constraint, s string) error {
	if c.MaxLen != nil && int64(len([]rune(s))) > *c.MaxLen {
		return errors.New("longer than max_len")
	}
	if len(c.Enum) > 0 && !slices.Contains(c.Enum, s) {
		return errors.New("not in enum")
	}
	if c.Pattern != nil {
		if ok, err := semantic.MatchParam(*c.Pattern, s); err != nil || !ok {
			return errors.New("doesn't match pattern")
		}
	}
	return nil
}

func value(c payload.Constraint, v any) error {
	switch x := v.(type) {
	case string:
		return str(c, x)
	case int64:
		if c.Min != nil && x < *c.Min || c.Max != nil && x > *c.Max {
			return errors.New("outside min..max")
		}
	case bool:
		if c.Enum != nil || c.Pattern != nil || c.Min != nil || c.Max != nil || c.MaxLen != nil || c.MaxItems != nil {
			return errors.New("a bool parameter can't be constrained")
		}
	case []any:
		if c.MaxItems != nil && int64(len(x)) > *c.MaxItems {
			return errors.New("more than max_items")
		}
		for i, it := range x {
			s, ok := it.(string)
			if !ok {
				return fmt.Errorf("item %d not a string", i)
			}
			if err := str(c, s); err != nil {
				return fmt.Errorf("item %d: %w", i, err)
			}
		}
	default:
		return errors.New("unknown value type")
	}
	return nil
}

// Narrow checks that each constraint only narrows the task's parameter spec (5.10): the parameter exists, each key
// fits its type, enum is a subset (of the spec's enum, when it has one), min/max/max_len/max_items stay within the
// spec's. An extra pattern always narrows.
func Narrow(cs map[string]payload.Constraint, specs map[string]payload.ParamSpec) error {
	names := make([]string, 0, len(cs))
	for n := range cs {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		c := cs[n]
		sp, ok := specs[n]
		if !ok {
			return fmt.Errorf("param_constraints.%s: the task has no such parameter", n)
		}
		bad := func(f string, a ...any) error {
			return fmt.Errorf("param_constraints.%s: "+f, append([]any{n}, a...)...)
		}
		strSpec := sp
		if sp.Type == "string_list" && sp.Items != nil {
			strSpec = payload.ParamSpec{Type: "string", Enum: sp.Items.Enum, Pattern: sp.Items.Pattern, MaxLen: ptr(sp.Items.MaxLen)}
		}
		switch sp.Type {
		case "string", "string_list":
			if c.Min != nil || c.Max != nil {
				return bad("min/max only narrow an int parameter")
			}
			if c.MaxItems != nil && sp.Type != "string_list" {
				return bad("max_items only narrows a string_list parameter")
			}
			if c.MaxItems != nil && sp.MaxItems != nil && *c.MaxItems > *sp.MaxItems {
				return bad("max_items %d above the task's %d", *c.MaxItems, *sp.MaxItems)
			}
			if c.MaxLen != nil && strSpec.MaxLen != nil && *c.MaxLen > *strSpec.MaxLen {
				return bad("max_len %d above the task's %d", *c.MaxLen, *strSpec.MaxLen)
			}
			for _, e := range c.Enum {
				if len(strSpec.Enum) > 0 && !slices.Contains(strSpec.Enum, e) {
					return bad("enum value %q isn't in the task's enum", e)
				}
			}
		case "int":
			if c.Enum != nil || c.Pattern != nil || c.MaxLen != nil || c.MaxItems != nil {
				return bad("only min/max narrow an int parameter")
			}
			if c.Min != nil && sp.Min != nil && *c.Min < *sp.Min || c.Max != nil && sp.Max != nil && *c.Max > *sp.Max {
				return bad("min/max outside the task's range")
			}
			if c.Min != nil && c.Max != nil && *c.Min > *c.Max {
				return bad("min above max")
			}
		default:
			return bad("a %s parameter can't be constrained", sp.Type)
		}
	}
	return nil
}

func ptr(n int64) *int64 {
	if n == 0 {
		return nil
	}
	return &n
}
