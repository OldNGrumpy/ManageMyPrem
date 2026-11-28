// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"mmp/common/payload"
	"mmp/server/internal/audit"
	"mmp/server/internal/confirm"
	"mmp/server/internal/db"
	"mmp/server/internal/jobs"
	"mmp/server/internal/keys"
	"mmp/server/internal/rollout"
)

func int64s(s string) ([]int64, error) {
	var out []int64
	for _, p := range strings.Split(s, ",") {
		n, err := strconv.ParseInt(strings.TrimSpace(p), 10, 64)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, nil
}

// rolloutCmd is mmp-admin rollout create|list|show|pause|resume|abort|reboot (LLD Server 9.2, 12.1; reboot N233).
func rolloutCmd(ctx context.Context, sub string, args []string) {
	fs := flag.NewFlagSet("rollout "+sub, flag.ExitOnError)
	cfgPath := fs.String("config", "/etc/mmp/server.json", "config")
	asJSON := fs.Bool("json", false, "show/list: JSON")
	yes := fs.Bool("yes", false, "abort: don't ask")
	name := fs.String("name", "", "create: a name for the rollout")
	task := fs.String("task", "", "create: task digest (sha256:…)")
	auth := fs.String("authorization", "batch", "create: batch (one batch approval per ring, mmp-approve), none, or standing (with --standing)")
	standingID := fs.String("standing", "", "create: the active standing approval every ring runs under (--authorization standing)")
	rings := fs.String("ring-percent", "5,25", "create: ring 0 and ring 1 in percent of the targets; ring 2 is the rest")
	waits := fs.String("wait", "", "create: seconds to wait after ring 0 and ring 1 (default 86400,86400; with --urgent 7200,7200)")
	urgent := fs.Bool("urgent", false, "create: urgent waits (2 h)")
	stop := fs.Int64("stop-percent", 10, "create: stop when a ring's bad devices exceed this share (at least 1 device)")
	checkin := fs.Int64("checkin-timeout", 2700, "create: seconds after a finished job for the gate's evidence (R110)")
	validity := fs.Int64("validity", 86400, "create: each ring job's not_after − not_before, seconds")
	reboot := fs.String("reboot", "", "create: after-install = each ring batch also restarts each device after its wua.install (N222)")
	rebootTask := fs.String("reboot-task", "", "create: the system.reboot task for --reboot (default: the only one in the active catalog)")
	var params, devices, classes, services multi
	fs.Var(&params, "param", "create: name=value (repeat)")
	fs.Var(&devices, "device-id", "create: target device (repeat)")
	fs.Var(&classes, "class", "create: every active device with this class (repeat)")
	fs.Var(&services, "require-service", "create: a service that must be running in the gate's HEALTH (repeat)")
	fs.Parse(args)
	cfg, d := openDB(*cfgPath)
	actor := "admin:" + os.Getenv("USER")
	eng := &rollout.Engine{DB: d, HealthMaxAgeS: cfg.Rollout.HealthMaxAgeMin * 60}
	arg := func() string {
		if fs.NArg() != 1 {
			die(fmt.Errorf("rollout %s ROLLOUT_ID", sub))
		}
		return fs.Arg(0)
	}
	switch sub {
	case "create":
		var env []byte
		if err := d.QueryRowContext(ctx, "SELECT envelope FROM catalog_items WHERE digest = ?", *task).Scan(&env); err != nil {
			die(fmt.Errorf("task %s: %w", *task, err))
		}
		var t payload.Task
		if err := db.PayloadOf(env, &t); err != nil {
			die(err)
		}
		p, err := jobs.ParseParams(t.Params, params)
		if err != nil {
			die(err)
		}
		targets := append([]string{}, devices...)
		for _, c := range classes {
			rows, err := d.QueryContext(ctx, "SELECT device_id FROM devices WHERE state = 'active' AND JSON_CONTAINS(classes, JSON_QUOTE(?))", c)
			if err != nil {
				die(err)
			}
			for rows.Next() {
				var id string
				rows.Scan(&id)
				targets = append(targets, id)
			}
			rows.Close()
		}
		pol := rollout.Policy{StopPercent: *stop, CheckinTimeoutS: *checkin, ValidityS: *validity, RequiredServices: services, Urgent: *urgent,
			Reboot: *reboot}
		if *reboot != "" {
			if pol.RebootTask = *rebootTask; pol.RebootTask == "" {
				if pol.RebootTask, err = activeRebootTask(ctx, d); err != nil {
					die(err)
				}
			}
		}
		if pol.RingPercent, err = int64s(*rings); err != nil {
			die(fmt.Errorf("--ring-percent: %w", err))
		}
		if *waits != "" {
			if pol.WaitS, err = int64s(*waits); err != nil {
				die(fmt.Errorf("--wait: %w", err))
			}
		}
		if *name == "" {
			*name = t.TaskID
		}
		id, err := eng.Create(ctx, rollout.CreateRequest{Name: *name, TaskDigest: *task, Params: p, DeviceIDs: targets, Policy: pol,
			Auth: *auth, StandingID: *standingID, CreatedBy: actor})
		if err != nil {
			die(err)
		}
		signer, err := keys.Open(cfg.Keys.Job, cfg.Keys.JobCredential)
		if err != nil {
			die(err)
		}
		eng.Creator = &jobs.Creator{DB: d, Signer: signer, InstallationID: cfg.InstallationID, Now: time.Now}
		if err := eng.Evaluate(ctx, id); err != nil {
			die(fmt.Errorf("rollout %s created, ring 0 not planned (the worker retries): %w", id, err))
		}
		v, err := rollout.Show(ctx, d, id)
		if err != nil {
			die(err)
		}
		fmt.Printf("rollout %s created, %d devices\n", id, len(v.Devices))
		for _, r := range v.Rings {
			if r.Ring == 0 && r.BatchID != "" {
				fmt.Printf("ring 0 batch %s awaiting approval: mmp-approve approve %s\n", r.BatchID, r.BatchID)
			}
		}
		v.Text(os.Stdout)
	case "list":
		l, err := rollout.List(ctx, d)
		if err != nil {
			die(err)
		}
		if *asJSON {
			json.NewEncoder(os.Stdout).Encode(l)
			return
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "ROLLOUT\tNAME\tSTATE\tRING\tDEVICES\tCREATED")
		for _, s := range l {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%d\t%s\n", s.ID, s.Name, s.State, s.CurrentRing, s.Devices, s.CreatedAt)
		}
		tw.Flush()
	case "show":
		v, err := rollout.Show(ctx, d, arg())
		if err != nil {
			die(err)
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			enc.Encode(v)
			return
		}
		v.Text(os.Stdout)
	case "reboot":
		// N233: a fresh system.reboot for a reboot_outstanding device, linked to the rollout.
		if fs.NArg() != 2 {
			die(fmt.Errorf("rollout reboot ROLLOUT_ID DEVICE_ID"))
		}
		signer, err := keys.Open(cfg.Keys.Job, cfg.Keys.JobCredential)
		if err != nil {
			die(err)
		}
		eng.Creator = &jobs.Creator{DB: d, Signer: signer, InstallationID: cfg.InstallationID, Now: time.Now}
		job, state, err := eng.Reboot(ctx, fs.Arg(0), fs.Arg(1), actor)
		if err != nil {
			die(err)
		}
		fmt.Printf("reboot job %s created (%s) for device %s in rollout %s\n", job, state, fs.Arg(1), fs.Arg(0))
		if state == "awaiting_approval" {
			fmt.Printf("approve it: mmp-approve approve %s\n", job)
		}
	case "pause", "resume", "abort":
		id := arg()
		var err error
		switch sub {
		case "pause":
			err = eng.Pause(ctx, id, actor)
		case "resume":
			err = eng.Resume(ctx, id, actor)
		case "abort":
			confirm.Require("mmp-admin", "abort rollout "+id+" (its jobs not yet delivered are cancelled)", *yes)
			err = eng.Abort(ctx, id, actor)
		}
		if err != nil {
			die(err)
		}
		var state string
		d.QueryRowContext(ctx, "SELECT state FROM rollouts WHERE rollout_id = ?", id).Scan(&state)
		fmt.Printf("rollout %s %s\n", id, state)
	default:
		usage()
	}
}

// activeRebootTask is the one system.reboot TASK of the active catalog (--reboot without --reboot-task).
func activeRebootTask(ctx context.Context, d *sql.DB) (string, error) {
	rows, err := d.QueryContext(ctx, `SELECT i.digest, i.envelope FROM catalog_active a JOIN catalog_items i ON i.digest = a.digest
		WHERE a.generation = (SELECT MAX(generation) FROM catalog_active) AND i.kind = 'TASK'`)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	var found []string
	for rows.Next() {
		var digest string
		var env []byte
		if err := rows.Scan(&digest, &env); err != nil {
			return "", err
		}
		var t payload.Task
		if db.PayloadOf(env, &t) == nil && t.Kind == "builtin" && t.Action == "system.reboot" {
			found = append(found, digest)
		}
	}
	if len(found) != 1 {
		return "", fmt.Errorf("--reboot: %d system.reboot tasks in the active catalog; name one with --reboot-task", len(found))
	}
	return found[0], rows.Err()
}

// tagCmd is mmp-admin device tag|untag DEVICE_ID TAG (the rollout engine reads canary, 9.2).
func tagCmd(ctx context.Context, sub string, args []string) {
	fs := flag.NewFlagSet("device "+sub, flag.ExitOnError)
	cfgPath := fs.String("config", "/etc/mmp/server.json", "config")
	fs.Parse(args)
	if fs.NArg() != 2 {
		die(fmt.Errorf("device %s DEVICE_ID TAG", sub))
	}
	_, d := openDB(*cfgPath)
	dev, tag := fs.Arg(0), fs.Arg(1)
	if _, err := db.GetDevice(ctx, d, dev); err != nil {
		die(fmt.Errorf("device %s: %w", dev, err))
	}
	err := db.Tx(ctx, d, func(tx *sql.Tx) error {
		var err error
		if sub == "tag" {
			_, err = tx.ExecContext(ctx, "INSERT IGNORE INTO device_tags (device_id, tag) VALUES (?, ?)", dev, tag)
		} else {
			_, err = tx.ExecContext(ctx, "DELETE FROM device_tags WHERE device_id = ? AND tag = ?", dev, tag)
		}
		if err != nil {
			return err
		}
		return audit.Append(ctx, tx, "admin:"+os.Getenv("USER"), "device."+sub, dev, map[string]any{"tag": tag})
	})
	if err != nil {
		die(err)
	}
	fmt.Printf("device %s %sged %s\n", dev, sub, tag)
}
