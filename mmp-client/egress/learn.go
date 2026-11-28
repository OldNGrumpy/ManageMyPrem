// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build linux

package egress

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Learned redirects (LLD Client 7.3.1, L5), from the PoC (PoC-LinuxEgress/src/redirects.go, egress.go): per task,
// hosts learned from plain-HTTP responses of configured hosts (3xx Location, Link rel=duplicate, Metalink, JSON
// mirror lists), one hop only, except a 3xx from a learned host to its own subdomain. Each learned host keeps every
// other check (credentials and cgroup, port, DNS, destination address, dial the checked IP).

type learnedSet struct {
	mu    sync.Mutex
	now   func() time.Time
	tasks map[string]map[string]learnedHost // run ID -> "scheme://host"
}

type learnedHost struct {
	From    string
	Expires time.Time
}

// redirectTarget validates a URL against the request URL and returns the scheme and normalized host, or a reason.
func redirectTarget(reqURL *url.URL, location string) (scheme, host, reason string) {
	loc, err := url.Parse(strings.TrimSpace(location))
	if err != nil || location == "" {
		return "", "", "bad_location"
	}
	loc = reqURL.ResolveReference(loc)
	if loc.Scheme != "http" && loc.Scheme != "https" {
		return "", "", "scheme"
	}
	if loc.User != nil {
		return "", "", "userinfo"
	}
	if pt := loc.Port(); pt != "" && !(loc.Scheme == "http" && pt == "80") && !(loc.Scheme == "https" && pt == "443") {
		return "", "", "port"
	}
	h, _, ok := normalize(loc.Hostname() + ":443")
	if !ok {
		return "", "", "host_invalid"
	}
	return loc.Scheme, h, ""
}

func (l *learnedSet) clock() time.Time {
	if l.now != nil {
		return l.now()
	}
	return time.Now()
}

func (l *learnedSet) learn(run, scheme, host, from string, ttl time.Duration, max int) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.tasks == nil {
		l.tasks = map[string]map[string]learnedHost{}
	}
	m := l.tasks[run]
	if m == nil {
		m = map[string]learnedHost{}
		l.tasks[run] = m
	}
	now := l.clock()
	for k, v := range m {
		if now.After(v.Expires) {
			delete(m, k)
		}
	}
	key := scheme + "://" + host
	if _, ok := m[key]; !ok && len(m) >= max {
		return "redirect_limit"
	}
	m[key] = learnedHost{From: from, Expires: now.Add(ttl)}
	return ""
}

func (l *learnedSet) lookup(run, scheme, host string) (string, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	v, ok := l.tasks[run][scheme+"://"+host]
	if !ok || l.clock().After(v.Expires) {
		return "", false
	}
	return v.From, true
}

func (l *learnedSet) hosts(run string) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := []string{}
	for k := range l.tasks[run] {
		out = append(out, k)
	}
	return out
}

func (l *learnedSet) drop(run string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.tasks, run)
}

// learnFrom applies 7.3.1 to one plain-HTTP response of host (learnedFrom != "": host is itself learned).
func (p *Proxy) learnFrom(t *Task, host, learnedFrom string, req *http.Request, resp *http.Response) {
	ttl, max, on := p.redirectLimits()
	if !on {
		return
	}
	try := func(sch, h, how string) {
		if p.configured(h) {
			return
		}
		if why := p.learned.learn(t.RunID, sch, h, host, ttl, max); why != "" {
			p.Log.Printf("nolearn run=%s host=%s from=%s how=%s reason=%s", t.RunID, h, host, how, why)
			return
		}
		p.Log.Printf("learn run=%s host=%s://%s from=%s how=%s", t.RunID, sch, h, host, how)
	}
	if learnedFrom == "" {
		for _, u := range duplicateLinks(resp.Header.Values("Link")) {
			if sch, h, why := redirectTarget(req.URL, u); why == "" {
				try(sch, h, "link")
			}
		}
	}
	switch ct := strings.ToLower(resp.Header.Get("Content-Type")); {
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		sch, h, why := redirectTarget(req.URL, resp.Header.Get("Location"))
		if why != "" {
			return
		}
		if learnedFrom != "" && !strings.HasSuffix(h, "."+host) {
			p.Log.Printf("nolearn run=%s host=%s from=%s reason=chained_redirect", t.RunID, h, host)
			return
		}
		try(sch, h, "redirect")
	case resp.StatusCode == 200 && learnedFrom == "" && (strings.Contains(req.URL.RawQuery, "mirrorlist") || strings.Contains(ct, "json")):
		for _, u := range jsonURLs(peek(resp)) {
			if sch, h, why := redirectTarget(req.URL, u); why == "" {
				try(sch, h, "mirrorlist")
			}
		}
	case resp.StatusCode == 200 && learnedFrom == "" && strings.Contains(ct, "metalink"):
		for _, u := range metalinkURLs(peek(resp)) {
			if sch, h, why := redirectTarget(req.URL, u); why == "" {
				try(sch, h, "metalink")
			}
		}
	}
}

// peek reads up to 2 MiB of the body and puts it back, so the response is forwarded unchanged.
func peek(resp *http.Response) []byte {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	rest := resp.Body
	resp.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(body), rest), rest}
	return body
}

func metalinkURLs(b []byte) []string {
	var out []string
	d := xml.NewDecoder(bytes.NewReader(b))
	in := false
	for {
		t, err := d.Token()
		if err != nil {
			return out
		}
		switch x := t.(type) {
		case xml.StartElement:
			in = x.Name.Local == "url" || x.Name.Local == "metaurl"
		case xml.CharData:
			if in {
				if u := strings.TrimSpace(string(x)); u != "" {
					out = append(out, u)
				}
			}
		case xml.EndElement:
			in = false
		}
	}
}

func duplicateLinks(vals []string) []string {
	var out []string
	for _, v := range vals {
		for _, part := range strings.Split(v, ",") {
			part = strings.TrimSpace(part)
			end := strings.Index(part, ">")
			if !strings.HasPrefix(part, "<") || end < 0 {
				continue
			}
			params := strings.ToLower(part[end+1:])
			if strings.Contains(params, "rel=duplicate") || strings.Contains(params, `rel="duplicate"`) {
				out = append(out, part[1:end])
			}
		}
	}
	return out
}

func jsonURLs(b []byte) []string {
	var v any
	if json.Unmarshal(b, &v) != nil {
		return nil
	}
	var out []string
	var walk func(any)
	walk = func(x any) {
		switch t := x.(type) {
		case string:
			if strings.HasPrefix(t, "http://") || strings.HasPrefix(t, "https://") {
				out = append(out, t)
			}
		case []any:
			for _, e := range t {
				walk(e)
			}
		case map[string]any:
			for _, e := range t {
				walk(e)
			}
		}
	}
	walk(v)
	return out
}
