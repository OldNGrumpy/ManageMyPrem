// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package wua

import (
	"errors"
	"regexp"
	"strconv"
	"strings"

	"mmp/common/schema"
)

var (
	reHost      = regexp.MustCompile(`^(?:[a-z0-9]([a-z0-9.-]*[a-z0-9])?|\[[0-9a-f:.]+\])$`)
	rePathChars = regexp.MustCompile(`^[A-Za-z0-9._~!$&'()*+,;=:@%/-]*$`)
	rePort      = regexp.MustCompile(`^[0-9]{1,5}$`)
	reEndpoint  = regexp.MustCompile(`^(?:` + schema.EndpointPattern + `)$`)

	ErrEndpoint = errors.New("wua: WSUS endpoint not usable")
)

// NormalizeEndpoint turns the WUServer policy value into the source_endpoint of a wua.* result (change list v2.28
// N131). On ErrEndpoint (the value can't be normalized), and when WUServer can't be read, the executor signs
// source_endpoint null for a wsus result (v2.29 N133); it never substitutes a later value. Rules: spaces and tabs trimmed, http or https, scheme and host lower-cased, an optional port 1–65535 kept as written,
// the path kept without trailing '/', and no userinfo, query or fragment; at most 512 characters.
func NormalizeEndpoint(raw string) (string, error) {
	s := strings.Trim(raw, " \t")
	scheme, rest, ok := strings.Cut(s, "://")
	scheme = strings.ToLower(scheme)
	if !ok || scheme != "http" && scheme != "https" || strings.ContainsAny(rest, "?#") {
		return "", ErrEndpoint
	}
	auth, path := rest, ""
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		auth, path = rest[:i], rest[i:]
	}
	if strings.Contains(auth, "@") {
		return "", ErrEndpoint
	}
	host, port := auth, ""
	if strings.HasPrefix(auth, "[") {
		if k := strings.IndexByte(auth, ']'); k > 0 {
			host, port = auth[:k+1], auth[k+1:]
		}
	} else if h, p, found := strings.Cut(auth, ":"); found {
		host, port = h, ":"+p
	}
	host = strings.ToLower(host)
	if !reHost.MatchString(host) {
		return "", ErrEndpoint
	}
	if port != "" {
		n, err := strconv.Atoi(port[1:])
		if !rePort.MatchString(port[1:]) || err != nil || n < 1 || n > 65535 {
			return "", ErrEndpoint
		}
	}
	path = strings.TrimRight(path, "/")
	if !rePathChars.MatchString(path) {
		return "", ErrEndpoint
	}
	out := scheme + "://" + host + port + path
	if len(out) > 512 || !reEndpoint.MatchString(out) {
		return "", ErrEndpoint
	}
	return out, nil
}

// Install outcomes (N130, N196).
const (
	OutcomeOK          = "ok"
	OutcomeNothingToDo = "nothing_to_do"
	OutcomeFailed      = "failed"
)

// InstallOutcome is the server's derived outcome of a wua.install result (N130, N196): "ok" when no selected update
// failed and at least one was selected; "nothing_to_do" when nothing was selected and there is no result-level
// reason; "failed" otherwise (a failed update, or a result-level reason, N127). The health gate needs a finished
// RESULT and "ok", or "nothing_to_do" with the conditions of Server 9.2 (all_security passes; an explicit KB list
// needs the KBs in a later INVENTORY); the stop rule counts "failed" as a failed job. structured must have passed
// schema.Structured.
func InstallOutcome(structured map[string]any) string {
	c, _ := structured["counts"].(map[string]any)
	if _, reason := structured["reason"]; reason {
		return OutcomeFailed
	}
	var sum int64
	for _, v := range c {
		n, _ := v.(int64)
		sum += n
	}
	if f, _ := c["failed"].(int64); f > 0 {
		return OutcomeFailed
	}
	if sum == 0 {
		return OutcomeNothingToDo
	}
	return OutcomeOK
}
