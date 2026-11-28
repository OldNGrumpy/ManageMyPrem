// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package platform reads what the executor needs from the OS (LLD Client 1.1): boot identity (Common 5.13, R130),
// OS release and time synchronization, for Linux (platform_unix.go) and Windows (platform_windows.go).
package platform

import "time"

// Now is the clock the executor uses (Unix seconds); a variable so tests can move it.
var Now = func() int64 { return time.Now().Unix() }
