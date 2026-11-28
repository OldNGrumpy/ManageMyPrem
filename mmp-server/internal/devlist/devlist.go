// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package devlist reads the device registry for `mmp-admin device list` and `device show` (read-only).
package devlist

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"
	"time"
)

// States a device can be in (LLD Server 3).
var States = []string{"pending", "active", "blocked", "retired"}

// Device is one row of the registry.
type Device struct {
	DeviceID         string   `json:"device_id"`
	State            string   `json:"state"`
	OSFamily         string   `json:"os_family"`
	Hostname         string   `json:"hostname"`
	Classes          []string `json:"classes"`
	RecordVersion    int64    `json:"record_version"`
	LastSeen         *int64   `json:"last_seen,omitempty"` // Unix seconds
	ExecutorKeyID    string   `json:"executor_key_id"`
	ExecutorAlg      string   `json:"executor_alg"`
	ClientVersion    string   `json:"client_version,omitempty"`
	KeyStorage       string   `json:"key_storage,omitempty"`
	IsolationReasons []string `json:"isolation_reasons,omitempty"`
	Certs            []Cert   `json:"certs,omitempty"` // show only
}

// Cert is one of a device's client certificates (device_certs).
type Cert struct {
	Serial   string `json:"serial"`
	State    string `json:"state"`
	Source   string `json:"source"`
	IssuedAt int64  `json:"issued_at"`
	NotAfter int64  `json:"not_after"`
}

const cols = `device_id, state, os_family, COALESCE(hostname_reported, ''), classes, record_version,
	CAST(UNIX_TIMESTAMP(last_seen_at) AS SIGNED), executor_key_id, executor_alg, COALESCE(client_version, ''),
	COALESCE(key_storage, ''), isolation_reasons FROM devices`

func scan(rs interface{ Scan(...any) error }) (*Device, error) {
	var d Device
	var classes, iso sql.NullString
	var seen sql.NullInt64
	if err := rs.Scan(&d.DeviceID, &d.State, &d.OSFamily, &d.Hostname, &classes, &d.RecordVersion, &seen, &d.ExecutorKeyID,
		&d.ExecutorAlg, &d.ClientVersion, &d.KeyStorage, &iso); err != nil {
		return nil, err
	}
	d.Classes = []string{}
	if classes.Valid {
		json.Unmarshal([]byte(classes.String), &d.Classes)
	}
	if iso.Valid {
		json.Unmarshal([]byte(iso.String), &d.IsolationReasons)
	}
	if seen.Valid {
		d.LastSeen = &seen.Int64
	}
	return &d, nil
}

// List returns the devices, sorted by hostname (then device ID), optionally only those in state.
func List(ctx context.Context, d *sql.DB, state string) ([]Device, error) {
	q, args := "SELECT "+cols, []any{}
	if state != "" {
		if !valid(state) {
			return nil, fmt.Errorf("devlist: state %q, want one of %s", state, strings.Join(States, ", "))
		}
		q += " WHERE state = ?"
		args = append(args, state)
	}
	rows, err := d.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Device{}
	for rows.Next() {
		dev, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *dev)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := strings.ToLower(out[i].Hostname), strings.ToLower(out[j].Hostname)
		if a != b {
			return a < b
		}
		return out[i].DeviceID < out[j].DeviceID
	})
	return out, rows.Err()
}

// ErrNotFound is an unknown device ID.
var ErrNotFound = errors.New("devlist: no such device")

// Show returns one device with its certificates (newest first).
func Show(ctx context.Context, d *sql.DB, id string) (*Device, error) {
	dev, err := scan(d.QueryRowContext(ctx, "SELECT "+cols+" WHERE device_id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	rows, err := d.QueryContext(ctx, `SELECT serial, state, source, CAST(UNIX_TIMESTAMP(issued_at) AS SIGNED),
		CAST(UNIX_TIMESTAMP(not_after) AS SIGNED) FROM device_certs WHERE device_id = ? ORDER BY issued_at DESC, serial`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var c Cert
		if err := rows.Scan(&c.Serial, &c.State, &c.Source, &c.IssuedAt, &c.NotAfter); err != nil {
			return nil, err
		}
		dev.Certs = append(dev.Certs, c)
	}
	return dev, rows.Err()
}

func valid(s string) bool {
	for _, x := range States {
		if s == x {
			return true
		}
	}
	return false
}

func when(t *int64) string {
	if t == nil {
		return "never"
	}
	return time.Unix(*t, 0).UTC().Format("2006-01-02 15:04 UTC")
}

// Table writes devices as an aligned table.
func Table(w io.Writer, devs []Device) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "HOSTNAME\tDEVICE ID\tSTATE\tOS\tCLASSES\tRECORD\tLAST SEEN\tEXECUTOR KEY")
	for _, d := range devs {
		host := d.Hostname
		if host == "" {
			host = "-"
		}
		classes := strings.Join(d.Classes, ",")
		if classes == "" {
			classes = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\tv%d\t%s\t%s (%s)\n", host, d.DeviceID, d.State, d.OSFamily, classes, d.RecordVersion,
			when(d.LastSeen), d.ExecutorKeyID, d.ExecutorAlg)
	}
	tw.Flush()
}

// Detail writes one device with its certificates.
func Detail(w io.Writer, d *Device) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	row := func(k, v string) { fmt.Fprintf(tw, "%s\t%s\n", k, v) }
	row("device", d.DeviceID)
	row("hostname", d.Hostname)
	row("state", d.State)
	row("os_family", d.OSFamily)
	row("classes", strings.Join(d.Classes, ", "))
	row("record version", fmt.Sprint(d.RecordVersion))
	row("last seen", when(d.LastSeen))
	row("executor key", d.ExecutorKeyID+" ("+d.ExecutorAlg+")")
	if d.ClientVersion != "" {
		row("client version", d.ClientVersion)
	}
	if d.KeyStorage != "" {
		row("key storage", d.KeyStorage)
	}
	if len(d.IsolationReasons) > 0 {
		row("isolation reasons", strings.Join(d.IsolationReasons, ", "))
	}
	tw.Flush()
	fmt.Fprintln(w, "certificates:")
	if len(d.Certs) == 0 {
		fmt.Fprintln(w, "  none")
	}
	tw = tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, c := range d.Certs {
		fmt.Fprintf(tw, "  %s\t%s\t%s\tissued %s\tnot after %s\n", c.Serial, c.State, c.Source, when(&c.IssuedAt), when(&c.NotAfter))
	}
	tw.Flush()
}
