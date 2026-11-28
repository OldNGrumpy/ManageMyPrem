// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package enroll_test

import (
	"context"
	"database/sql"
	"os"
	"strings"
	"testing"
	"time"
	_ "time/tzdata"

	"mmp/server/internal/ca"
	"mmp/server/internal/enroll"
	"mmp/server/internal/fixture"

	_ "github.com/go-sql-driver/mysql"
)

// RecordDraft queues the next record version with new classes; a device without a signed record has none to base on.
func TestRecordDraft(t *testing.T) {
	f := fixture.New(t)
	ctx := context.Background()
	r, err := enroll.RecordDraft(ctx, f.DB, f.DeviceID, []string{"lab", "web"}, "test")
	if err != nil || r.RecordVersion != 2 || len(r.Classes) != 2 {
		t.Fatalf("draft: %v %+v", err, r)
	}
	var n int
	f.DB.QueryRow("SELECT COUNT(*) FROM device_record_drafts WHERE device_id = ? AND record_version = 2 AND state = 'pending'", f.DeviceID).Scan(&n)
	if n != 1 {
		t.Fatal("no pending draft")
	}
	if _, err := enroll.RecordDraft(ctx, f.DB, "01928f3e-0000-7000-8000-0000000000ee", nil, "test"); err == nil {
		t.Fatal("draft for an unknown device")
	}
}

// fix-cert-times: with the database server's zone and the process zone both Europe/Stockholm, a certificate's
// issue and expiry times read back 30 days apart and issued "now". Before the fix NOW(6) wrote local time next to a
// Go UTC not_after, an hour apart.
func TestCertTimesUTC(t *testing.T) {
	base := strings.TrimSuffix(os.Getenv("MMP_TEST_DSN"), "/") + "/"
	if base == "/" {
		t.Skip("MMP_TEST_DSN not set")
	}
	admin, err := sql.Open("mysql", base)
	if err != nil {
		t.Fatal(err)
	}
	var was string
	admin.QueryRow("SELECT @@global.time_zone").Scan(&was)
	if _, err := admin.Exec("SET GLOBAL time_zone = '+01:00'"); err != nil {
		admin.Close()
		t.Skipf("can't set the global time zone: %v", err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec("SET GLOBAL time_zone = '" + strings.ReplaceAll(was, "'", "") + "'"); err != nil {
			t.Errorf("restore the global time zone %q: %v", was, err)
		}
		admin.Close()
	})
	sthlm, err := time.LoadLocation("Europe/Stockholm")
	if err != nil {
		t.Fatal(err)
	}
	old := time.Local
	time.Local = sthlm
	t.Cleanup(func() { time.Local = old })

	f := fixture.New(t) // connects after the change: a new session would default to +01:00
	var zone string
	f.DB.QueryRow("SELECT @@session.time_zone").Scan(&zone)
	if zone != "+00:00" {
		t.Fatalf("session time zone %q, want +00:00", zone)
	}
	var issued, notAfter int64
	if err := f.DB.QueryRow(`SELECT CAST(UNIX_TIMESTAMP(issued_at) AS SIGNED), CAST(UNIX_TIMESTAMP(not_after) AS SIGNED)
		FROM device_certs WHERE device_id = ?`, f.DeviceID).Scan(&issued, &notAfter); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	if d := now - issued; d < -60 || d > 300 {
		t.Errorf("issued_at %d is %d s from now", issued, d)
	}
	want := int64(ca.DeviceCertDays) * 86400
	if d := notAfter - issued; d < want-600 || d > want+600 {
		t.Errorf("not_after - issued_at = %d s, want %d ± 600 (an hour off means mixed zones)", d, want)
	}
	var lag int64
	f.DB.QueryRow("SELECT TIMESTAMPDIFF(SECOND, UTC_TIMESTAMP(6), NOW(6))").Scan(&lag)
	if lag != 0 {
		t.Errorf("NOW(6) is %d s from UTC", lag)
	}
}
