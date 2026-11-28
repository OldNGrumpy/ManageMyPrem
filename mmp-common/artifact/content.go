// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package artifact

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"mmp/common/payload"
)

var sha256Ref = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// SHA256 returns the hex digest of a sha256 identity (Common 5.4.2).
func SHA256(spec *payload.ArtifactSpec) (string, error) {
	if spec == nil {
		return "", errors.New("artifact: task has no artifact")
	}
	if spec.Identity["type"] != "sha256" {
		return "", fmt.Errorf("artifact: identity %v isn't implemented (sha256 only)", spec.Identity["type"])
	}
	v, _ := spec.Identity["value"].(string)
	if !sha256Ref.MatchString(v) {
		return "", errors.New("artifact: identity value isn't sha256:<64 hex>")
	}
	return strings.TrimPrefix(v, "sha256:"), nil
}

// ContentURL is the download URL of a sha256 artifact (slice 7, backlog N236): the first origin followed by the
// lowercase hex SHA-256, so the URL is content-addressed and needs no member beyond Common 5.4.2. The origin must end
// with "/" and the URL must match it (MatchPrefix). The server, the executor and the agent all build it this way.
func ContentURL(spec *payload.ArtifactSpec) (string, error) {
	hex, err := SHA256(spec)
	if err != nil {
		return "", err
	}
	if len(spec.Origins) == 0 || !strings.HasSuffix(spec.Origins[0], "/") {
		return "", errors.New("artifact: the first origin must end with /")
	}
	u := spec.Origins[0] + hex
	if ok, why := MatchPrefix(u, spec.Origins[0]); !ok {
		return "", fmt.Errorf("artifact: %s doesn't match its origin: %s", u, why)
	}
	return u, nil
}

// Allowed reports whether a URL (a redirect target) starts with one of the spec's origins or redirect origins.
func Allowed(spec *payload.ArtifactSpec, u string) bool {
	for _, p := range append(append([]string{}, spec.Origins...), spec.RedirectOrigins...) {
		if ok, _ := MatchPrefix(u, p); ok {
			return true
		}
	}
	return false
}
