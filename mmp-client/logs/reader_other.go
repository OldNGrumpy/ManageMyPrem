// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build !linux && !windows

package logs

import (
	"context"

	"mmp/common/payload"
)

// None reads nothing (other systems).
type None struct{}

func (None) Read(_ context.Context, _ *payload.LogFilters, c map[string]string, _ int) ([]Raw, map[string]string, error) {
	return nil, c, nil
}

// Default is this system's reader.
func Default() Reader { return None{} }
