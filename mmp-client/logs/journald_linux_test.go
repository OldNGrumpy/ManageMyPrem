// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package logs

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// LLD Client 8.3: the first run only takes the journal's end (no history); later runs read after the cursor without
// --priority (systemd 252 prints nothing for a cursor whose entry doesn't match it, N290) and match priority and units
// here; a cursor journalctl refuses restarts at the
// end (ErrCursorReset).
func TestJournald(t *testing.T) {
	dir := t.TempDir()
	args := filepath.Join(dir, "args")
	script := `#!/bin/sh
echo "$@" >> ` + args + `
case "$*" in
  *--show-cursor*) echo "-- cursor: head-1" ;;
  *after-cursor=gone*) echo "Failed to seek to cursor" >&2; exit 1 ;;
  *after-cursor=head-1*)
    echo '{"__CURSOR":"c1","__REALTIME_TIMESTAMP":"1795450000123456","PRIORITY":"3","MESSAGE":"disk error","_SYSTEMD_UNIT":"smartd.service","_PID":"12"}'
    echo '{"__CURSOR":"c2","__REALTIME_TIMESTAMP":"1795450001000000","PRIORITY":"6","MESSAGE":[104,105,255],"_SYSTEMD_UNIT":"sshd.service"}'
    echo '{"__CURSOR":"c3","__REALTIME_TIMESTAMP":"1795450002000000","PRIORITY":"6","MESSAGE":"cron","_SYSTEMD_UNIT":"cron.service"}' ;;
esac
`
	jc := filepath.Join(dir, "journalctl")
	os.WriteFile(jc, []byte(script), 0o755)
	j := &Journald{Path: jc}
	f := filtersOf(t, `{"linux":{"journald":[{"priority_max":4},{"units":["sshd.service"],"priority_max":6}]},"max_entry_bytes":1,"daily_cap_bytes":1,"on_cap":"stop"}`)
	out, cur, err := j.Read(context.Background(), f, map[string]string{}, 100)
	if err != nil || len(out) != 0 || cur["journald"] != "head-1" {
		t.Fatalf("first run: %v %v %v", err, out, cur)
	}
	out, cur, err = j.Read(context.Background(), f, cur, 100)
	if err != nil || len(out) != 2 || cur["journald"] != "c3" {
		t.Fatalf("second run: %v %+v %v", err, out, cur)
	}
	if out[0].TS != 1795450000 || out[0].Level != 3 || out[0].Fields["unit"] != "smartd.service" || out[0].Fields["pid"] != "12" ||
		out[1].Message != "hi\xff" {
		t.Fatalf("entries %+v", out)
	}
	b, _ := os.ReadFile(args)
	if !strings.Contains(string(b), "--quiet --after-cursor=head-1") || strings.Contains(string(b), "--priority") {
		t.Fatalf("args:\n%s", b)
	}
	_, cur, err = j.Read(context.Background(), f, map[string]string{"journald": "gone"}, 100)
	if !errors.Is(err, ErrCursorReset) || cur["journald"] != "head-1" {
		t.Fatalf("gone cursor: %v %v", err, cur)
	}
}
