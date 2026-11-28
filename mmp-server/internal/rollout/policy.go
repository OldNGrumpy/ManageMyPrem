// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package rollout is the rollout engine (LLD Server 9.2, HLD 5.1): rings, ring jobs with one batch approval per ring
// created only when the ring is due (D31), the health gate (R110, R130, R143, R153, R164, R165, R174, R227, R229,
// N196), device classification (R234), the stop rule over distinct devices (R231) and the ring transition (R232).
// Standing approvals (N172) are not built; a rollout never uninstalls anything. system.reboot rollouts and the
// reboot-after-install option (N222) are slice 6.
package rollout

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sort"
)

// Policy is a rollout policy (9.2; defaults HLD 5.1). Every value is a setting per rollout.
type Policy struct {
	// RingPercent sizes ring 0 and ring 1 in percent of the targets (ceil, ring 0 at least 1); ring 2 is the rest.
	// Ring 0 is the targets tagged canary instead, when any is.
	RingPercent []int64 `json:"ring_percent"`
	// WaitS is the wait after ring 0 and after ring 1, from the ring's start (its first job past approval).
	WaitS []int64 `json:"wait_s"`
	// StopPercent: the ring stops when its bad devices exceed this share of the ring (at least 1 device).
	StopPercent int64 `json:"stop_percent"`
	// CheckinTimeoutS: after a finished job, the time a device has to show the gate's evidence (R110: 2700 s after
	// a Windows cumulative update).
	CheckinTimeoutS int64 `json:"checkin_timeout_s"`
	// ValidityS is each ring job's not_after − not_before.
	ValidityS int64 `json:"validity_s"`
	// RequiredServices must be running in the gate's HEALTH sample.
	RequiredServices []string `json:"required_services"`
	Urgent           bool     `json:"urgent"`
	// Reboot is "" or "after-install" (N222): each ring batch also holds a RebootTask (system.reboot) job per device,
	// released after the device's wua.install finished with outcome ok and skipped when it had nothing to do; the
	// gate then needs the reboot's proof.
	Reboot     string `json:"reboot,omitempty"`
	RebootTask string `json:"reboot_task,omitempty"`
}

// RebootAfterInstall is the reboot option's one value (N222).
const RebootAfterInstall = "after-install"

// Defaults fills unset values: rings 5 % and 25 %, waits 24 h (urgent 2 h), stop at 10 %, check-in 2700 s, job
// validity 24 h.
func (p *Policy) Defaults() {
	if len(p.RingPercent) == 0 {
		p.RingPercent = []int64{5, 25}
	}
	if len(p.WaitS) == 0 {
		w := int64(86400)
		if p.Urgent {
			w = 7200
		}
		p.WaitS = []int64{w, w}
	}
	if p.StopPercent == 0 {
		p.StopPercent = 10
	}
	if p.CheckinTimeoutS == 0 {
		p.CheckinTimeoutS = 2700
	}
	if p.ValidityS == 0 {
		p.ValidityS = 86400
	}
	if p.RequiredServices == nil {
		p.RequiredServices = []string{}
	}
}

// Check refuses a policy the engine can't run.
func (p *Policy) Check() error {
	if len(p.RingPercent) != 2 || len(p.WaitS) != 2 {
		return errors.New("rollout: ring_percent and wait_s have two values (ring 0, ring 1)")
	}
	for _, v := range p.RingPercent {
		if v < 1 || v > 100 {
			return errors.New("rollout: ring_percent values are 1–100")
		}
	}
	for _, v := range append(p.WaitS, p.CheckinTimeoutS, p.ValidityS) {
		if v < 0 {
			return errors.New("rollout: waits and timeouts can't be negative")
		}
	}
	if p.StopPercent < 0 || p.StopPercent > 100 || p.ValidityS < 60 || p.CheckinTimeoutS < 60 {
		return errors.New("rollout: stop_percent 0–100, validity_s and checkin_timeout_s at least 60")
	}
	if p.Reboot != "" && p.Reboot != RebootAfterInstall {
		return errors.New("rollout: reboot is after-install or nothing")
	}
	if (p.Reboot == "") != (p.RebootTask == "") {
		return errors.New("rollout: reboot after-install needs its reboot task, and only then")
	}
	return nil
}

// Wait is the wait after ring r; the last ring has none.
func (p *Policy) Wait(r int) int64 {
	if r < len(p.WaitS) {
		return p.WaitS[r]
	}
	return 0
}

// Threshold is the stop rule's limit for a ring of n devices: stop_percent of n, at least 1 (9.2).
func Threshold(n, pct int64) int64 {
	return max(1, n*pct/100)
}

// Hash is SHA-256(rollout_id || device_id), hex (9.2 ring assignment).
func Hash(rolloutID, deviceID string) string {
	h := sha256.Sum256([]byte(rolloutID + deviceID))
	return hex.EncodeToString(h[:])
}

// Assign puts each target in a ring (9.2): ring 0 the targets tagged canary, or else the lowest RingPercent[0] % by
// Hash (ceil, at least 1); ring 1 the next RingPercent[1] % of all targets (ceil); ring 2 the rest. Stable for a
// rollout ID.
func Assign(rolloutID string, devices []string, canary map[string]bool, pct []int64) map[string]int {
	type d struct{ id, h string }
	var ds []d
	for _, id := range devices {
		ds = append(ds, d{id, Hash(rolloutID, id)})
	}
	sort.Slice(ds, func(i, j int) bool { return ds[i].h < ds[j].h })
	out := map[string]int{}
	n := int64(len(ds))
	ceil := func(p int64) int64 { return (n*p + 99) / 100 }
	var rest []d
	for _, x := range ds {
		if canary[x.id] {
			out[x.id] = 0
		} else {
			rest = append(rest, x)
		}
	}
	i := int64(0)
	if len(out) == 0 {
		for ; i < max(1, ceil(pct[0])) && i < int64(len(rest)); i++ {
			out[rest[i].id] = 0
		}
	}
	for k := int64(0); k < ceil(pct[1]) && i < int64(len(rest)); k, i = k+1, i+1 {
		out[rest[i].id] = 1
	}
	for ; i < int64(len(rest)); i++ {
		out[rest[i].id] = 2
	}
	return out
}
