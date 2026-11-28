// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package logs

// Default is this system's reader.
func Default() Reader { return &Journald{} }
