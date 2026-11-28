// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package logs

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strconv"
	"strings"

	"mmp/common/payload"
)

// Journald reads the journal with journalctl (LLD Client 8.3): one pass after the stored cursor, priority and units
// matched here; the cursor of the last entry read is the new one. No --priority: systemd 252 (RHEL 9) prints nothing
// for --after-cursor with a priority match when the cursor's own entry doesn't match (found on rhel-host, N290). The
// executor runs as root and reads the whole journal.
type Journald struct {
	Path string // journalctl; default /usr/bin/journalctl
}

func (j *Journald) path() string {
	if j.Path != "" {
		return j.Path
	}
	return "/usr/bin/journalctl"
}

// headCursor is the cursor of the journal's current end ("" for an empty journal).
func (j *Journald) headCursor(ctx context.Context) (string, error) {
	out, err := exec.CommandContext(ctx, j.path(), "--lines=0", "--show-cursor", "--no-pager", "--quiet").Output()
	if err != nil {
		return "", fmt.Errorf("journalctl --show-cursor: %w", err)
	}
	for _, l := range strings.Split(string(out), "\n") {
		if c, ok := strings.CutPrefix(strings.TrimSpace(l), "-- cursor: "); ok {
			return c, nil
		}
	}
	return "", nil
}

// field reads a journal JSON field: a string, or an array of bytes for non-UTF-8 values.
func field(v json.RawMessage) string {
	var s string
	if json.Unmarshal(v, &s) == nil {
		return s
	}
	var b []byte
	var nums []int
	if json.Unmarshal(v, &nums) == nil {
		for _, n := range nums {
			b = append(b, byte(n))
		}
		return string(b)
	}
	return ""
}

// Read implements Reader for source "journald".
func (j *Journald) Read(ctx context.Context, f *payload.LogFilters, cursors map[string]string, max int) ([]Raw, map[string]string, error) {
	next := map[string]string{}
	for k, v := range cursors {
		next[k] = v
	}
	if f.Linux == nil || len(f.Linux.Journald) == 0 {
		return nil, next, nil
	}
	cur := cursors["journald"]
	if cur == "" {
		c, err := j.headCursor(ctx)
		if err != nil {
			return nil, next, err
		}
		if c != "" {
			next["journald"] = c
			return nil, next, nil
		}
	}
	args := []string{"--output=json", "--no-pager", "--quiet"}
	if cur != "" {
		args = append(args, "--after-cursor="+cur)
	} else {
		args = append(args, "--since=-1min") // an empty journal: from now
	}
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(cctx, j.path(), args...)
	cmd.Env = []string{"LC_ALL=C", "SYSTEMD_COLORS=0"}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, next, err
	}
	if err := cmd.Start(); err != nil {
		return nil, next, err
	}
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 1<<20), 8<<20)
	var out []Raw
	read := 0
	for sc.Scan() && read < max {
		var m map[string]json.RawMessage
		if json.Unmarshal(sc.Bytes(), &m) != nil {
			continue
		}
		read++
		if c := field(m["__CURSOR"]); c != "" {
			next["journald"] = c
		}
		prio := int64(6)
		if p, err := strconv.ParseInt(field(m["PRIORITY"]), 10, 64); err == nil {
			prio = p
		}
		unit := field(m["_SYSTEMD_UNIT"])
		if !JournaldMatch(f.Linux.Journald, prio, unit) {
			continue
		}
		ts, _ := strconv.ParseInt(field(m["__REALTIME_TIMESTAMP"]), 10, 64)
		fields := map[string]string{}
		for k, name := range map[string]string{"_SYSTEMD_UNIT": "unit", "SYSLOG_IDENTIFIER": "identifier", "_PID": "pid", "_COMM": "comm"} {
			if v := field(m[k]); v != "" {
				fields[name] = v
			}
		}
		out = append(out, Raw{TS: ts / 1_000_000, Source: "journald", Native: "journald", Level: prio, Message: field(m["MESSAGE"]), Fields: fields})
	}
	if read >= max {
		cancel() // stopped early: journalctl may still be writing; its kill isn't an error
	}
	err = cmd.Wait() // all output read: wait for journalctl's own exit, never kill it (N302)
	if read < max && err != nil {
		if cur != "" && read == 0 { // the cursor is gone (rotation, vacuum): start again at the journal's end
			if c, herr := j.headCursor(ctx); herr == nil && c != "" {
				next["journald"] = c
				return nil, next, fmt.Errorf("%w: journalctl after the stored cursor: %v", ErrCursorReset, err)
			}
		}
		return nil, cursors, fmt.Errorf("journalctl: %w", err)
	}
	return out, next, nil
}
