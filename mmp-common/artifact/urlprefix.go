// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package artifact holds the artifact URL prefix rule (LLD Common 5.4.2): canonicalize both URL and prefix,
// compare authority exactly and path on segment boundaries. Hosts and paths must be ASCII; encoded separators
// (%2F, %5C, %00) are refused in the path only.
package artifact

import (
	"net"
	"net/url"
	"strconv"
	"strings"
)

type canonURL struct {
	host string
	port int
	path string
}

func isUnreserved(b byte) bool {
	return b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '-' || b == '.' || b == '_' || b == '~'
}

func canonical(raw string) (canonURL, string) {
	for i := 0; i < len(raw); i++ {
		if raw[i] > 127 {
			return canonURL{}, "non-ASCII (hosts and paths must be ASCII; punycode for IDNs)"
		}
	}
	// only the path is checked for encoded separators (query is ignored for matching; signed URLs carry %2F there)
	rawPath := raw
	if i := strings.Index(rawPath, "://"); i >= 0 {
		rawPath = rawPath[i+3:]
		if j := strings.IndexByte(rawPath, '/'); j >= 0 {
			rawPath = rawPath[j:]
		} else {
			rawPath = ""
		}
	}
	if j := strings.IndexAny(rawPath, "?#"); j >= 0 {
		rawPath = rawPath[:j]
	}
	lowPath := strings.ToLower(rawPath)
	if strings.ContainsAny(rawPath, "\\\x00") || strings.Contains(lowPath, "%2f") || strings.Contains(lowPath, "%5c") || strings.Contains(lowPath, "%00") {
		return canonURL{}, "forbidden character"
	}
	u, err := url.Parse(raw)
	if err != nil {
		return canonURL{}, "parse"
	}
	if u.Scheme != "https" {
		return canonURL{}, "not https"
	}
	if u.User != nil {
		return canonURL{}, "userinfo"
	}
	if u.Fragment != "" || strings.HasSuffix(raw, "#") {
		return canonURL{}, "fragment"
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return canonURL{}, "no host"
	}
	port := 443
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil {
			return canonURL{}, "bad port"
		}
		port = n
	}
	if net.ParseIP(host) == nil && strings.Trim(host, "0123456789.") == "" {
		return canonURL{}, "bad host"
	}
	// decode %XX of unreserved characters only, on the escaped path
	ep := u.EscapedPath()
	var b strings.Builder
	for i := 0; i < len(ep); i++ {
		if ep[i] == '%' && i+2 < len(ep) {
			if v, err := strconv.ParseUint(ep[i+1:i+3], 16, 8); err == nil && isUnreserved(byte(v)) {
				b.WriteByte(byte(v))
				i += 2
				continue
			}
		}
		b.WriteByte(ep[i])
	}
	p := removeDots(b.String())
	if p == "" {
		p = "/"
	}
	return canonURL{host, port, p}, ""
}

// removeDots implements RFC 3986 5.2.4 without collapsing empty segments.
func removeDots(p string) string {
	segs := strings.Split(p, "/")
	var out []string
	for i, s := range segs {
		last := i == len(segs)-1
		switch s {
		case ".":
			if last {
				out = append(out, "")
			}
		case "..":
			if len(out) > 1 {
				out = out[:len(out)-1]
			}
			if last {
				out = append(out, "")
			}
		default:
			out = append(out, s)
		}
	}
	r := strings.Join(out, "/")
	if !strings.HasPrefix(r, "/") {
		r = "/" + r
	}
	return r
}

func MatchPrefix(rawURL, rawPrefix string) (bool, string) {
	u, e := canonical(rawURL)
	if e != "" {
		return false, "url: " + e
	}
	p, e := canonical(rawPrefix)
	if e != "" {
		return false, "prefix: " + e
	}
	if u.host != p.host || u.port != p.port {
		return false, "authority"
	}
	ok := false
	if strings.HasSuffix(p.path, "/") {
		ok = strings.HasPrefix(u.path, p.path)
	} else {
		ok = u.path == p.path || strings.HasPrefix(u.path, p.path+"/")
	}
	if !ok {
		return false, "path"
	}
	return true, "ok"
}
