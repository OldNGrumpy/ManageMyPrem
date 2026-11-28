// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package fleet computes the fleet reference revision for repository freshness (LLD Server 9.7): the newest
// revision first seen more than grace ago; signed revisions only once any is signed; unsigned ones need at least
// two reporting devices and must not lie in the future (anti-poisoning).
package fleet

const (
	MinDevices  = 2
	FutureSlack = 3600 // seconds
)

type Revision struct {
	Revision  int64 `json:"revision"`
	FirstSeen int64 `json:"first_seen"`
	Signed    bool  `json:"signed"`
	Devices   int   `json:"devices"`
}

// Reference returns the reference revision or nil. keyDevices is the number of devices reporting the repo key.
func Reference(h []Revision, now, grace int64, keyDevices int) *int64 {
	if keyDevices < MinDevices {
		return nil
	}
	anySigned := false
	for _, x := range h {
		anySigned = anySigned || x.Signed
	}
	var ref *int64
	for i, x := range h {
		switch {
		case x.FirstSeen > now-grace:
		case anySigned && !x.Signed:
		case !anySigned && (x.Revision > now+FutureSlack || x.Devices < MinDevices):
		default:
			if ref == nil || x.Revision > *ref {
				ref = &h[i].Revision
			}
		}
	}
	return ref
}

// Stale reports whether a device revision is behind the reference.
func Stale(deviceRevision int64, ref *int64) bool { return ref != nil && deviceRevision < *ref }
