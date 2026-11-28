// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package executor

import (
	"encoding/json"
	"sync"

	"mmp/client/executor/store"
	"mmp/common/payload"
)

// stableBoot returns a Boot function that reports one boot identity per boot (Common 5.13): the ID from the
// platform, and the boot time first seen for that ID, kept in meta.boot_identity across executor restarts. The
// platform's boot time is derived from the current clock (Windows SYSTEM_TIMEOFDAY BootTime, Linux btime), so a
// clock step moves it; STATUS, RESULT, INVENTORY and HEALTH must still agree (lab, 23 Nov: W32time stepped WIN11-HOST's
// clock back 1.09 s and its boot time moved by a second). The meta value is read and written only here, at
// startup; later calls use memory.
func stableBoot(q store.Q, platformBoot func() payload.Boot) func() payload.Boot {
	var mu sync.Mutex
	cur := platformBoot()
	var saved payload.Boot
	if v, err := store.Meta(q, "boot_identity"); err == nil && v != "" && json.Unmarshal([]byte(v), &saved) == nil && saved.ID == cur.ID {
		cur = saved
	} else if b, err := json.Marshal(cur); err == nil {
		store.SetMeta(q, "boot_identity", string(b))
	}
	return func() payload.Boot {
		b := platformBoot()
		mu.Lock()
		defer mu.Unlock()
		if b.ID == cur.ID {
			return cur
		}
		cur = b // a new boot within this process's life can't happen; kept for safety
		return cur
	}
}
