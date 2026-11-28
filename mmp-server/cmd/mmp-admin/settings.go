// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"mmp/common/payload"
	"mmp/server/internal/db"
	"mmp/server/internal/keys"
	"mmp/server/internal/settings"
)

// groupCmd is mmp-admin group put|list|delete (LLD Server 6.2; static groups, slice 9a).
func groupCmd(ctx context.Context, sub string, args []string) {
	fs := flag.NewFlagSet("group "+sub, flag.ExitOnError)
	cfgPath := fs.String("config", "/etc/mmp/server.json", "config")
	name := fs.String("name", "", "group name")
	prio := fs.Int("priority", 0, "priority (unique; the highest wins per field)")
	all := fs.Bool("all", false, "every device is a member")
	file := fs.String("settings", "", "JSON file with the SETTINGS fields this group sets (Common 5.11), e.g. {\"maintenance_window_ids\":[\"night\"]}")
	asJSON := fs.Bool("json", false, "list: JSON")
	var devs, tags, classes multi
	fs.Var(&devs, "device-id", "member device ID (repeat)")
	fs.Var(&tags, "tag", "member admin tag (repeat)")
	fs.Var(&classes, "class", "member class (repeat)")
	fs.Parse(args)
	cfg, d := openDB(*cfgPath)
	actor := "admin:" + os.Getenv("USER")
	switch sub {
	case "put":
		if *name == "" || *prio == 0 {
			die(errors.New("group put --name N --priority P [--all | --device-id ID | --tag T | --class C]... [--settings FILE]"))
		}
		var v settings.Values
		if *file != "" {
			b, err := os.ReadFile(*file)
			if err != nil {
				die(err)
			}
			dec := json.NewDecoder(strings.NewReader(string(b)))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&v); err != nil {
				die(fmt.Errorf("--settings: %w", err))
			}
		}
		rule := settings.Rule{All: *all, DeviceIDs: devs, Tags: tags, Classes: classes}
		if err := db.Tx(ctx, d, func(tx *sql.Tx) error { return settings.Put(ctx, tx, *name, *prio, rule, v, actor) }); err != nil {
			die(err)
		}
		fmt.Printf("group %s (priority %d) saved\n", *name, *prio)
		publishAll(ctx, cfg.Keys.Job, cfg.Keys.JobCredential, cfg.InstallationID, d)
	case "delete":
		if fs.NArg() != 1 {
			die(errors.New("group delete NAME"))
		}
		var ok bool
		if err := db.Tx(ctx, d, func(tx *sql.Tx) (err error) { ok, err = settings.Delete(ctx, tx, fs.Arg(0)); return }); err != nil {
			die(err)
		}
		if !ok {
			die(fmt.Errorf("no group %s", fs.Arg(0)))
		}
		fmt.Printf("group %s deleted\n", fs.Arg(0))
		publishAll(ctx, cfg.Keys.Job, cfg.Keys.JobCredential, cfg.InstallationID, d)
	case "list":
		gs, err := settings.Groups(ctx, d)
		if err != nil {
			die(err)
		}
		if *asJSON {
			b, _ := json.MarshalIndent(gs, "", "  ")
			fmt.Println(string(b))
			return
		}
		fmt.Printf("%-8s  %-20s  %-40s  %s\n", "PRIORITY", "NAME", "RULE", "SETTINGS")
		for _, g := range gs {
			r, _ := json.Marshal(g.Rule)
			v, _ := json.Marshal(g.Values)
			fmt.Printf("%-8d  %-20s  %-40s  %s\n", g.Priority, g.Name, r, v)
		}
	default:
		usage()
	}
}

func publishAll(ctx context.Context, keyPath, keyCred, inst string, d *sql.DB) {
	signer, err := keys.Open(keyPath, keyCred)
	if err != nil {
		die(err)
	}
	p := &settings.Publisher{DB: d, Signer: signer, InstallationID: inst, Now: time.Now}
	n, err := p.PublishAll(ctx)
	if err != nil {
		die(err)
	}
	fmt.Printf("settings: %d devices got new SETTINGS\n", n)
}

// settingsCmd is mmp-admin settings show|publish.
func settingsCmd(ctx context.Context, sub string, args []string) {
	fs := flag.NewFlagSet("settings "+sub, flag.ExitOnError)
	cfgPath := fs.String("config", "/etc/mmp/server.json", "config")
	fs.Parse(args)
	cfg, d := openDB(*cfgPath)
	switch sub {
	case "publish":
		publishAll(ctx, cfg.Keys.Job, cfg.Keys.JobCredential, cfg.InstallationID, d)
	case "show":
		if fs.NArg() != 1 {
			die(errors.New("settings show DEVICE_ID"))
		}
		dev := fs.Arg(0)
		v, env, src, err := settings.Latest(ctx, d, dev)
		if err != nil {
			die(err)
		}
		if v == 0 {
			fmt.Println("signed: none yet")
		} else {
			var p map[string]any
			db.PayloadOf(env, &p)
			b, _ := json.MarshalIndent(p, "", "  ")
			fmt.Printf("signed: settings_version %d\n%s\nsources: %s\n", v, b, src)
		}
		c, err := settings.Compile(ctx, d, dev)
		if err != nil {
			fmt.Printf("compiled now: %v\n", err)
			return
		}
		if v > 0 {
			var cur payload.Settings
			same := db.PayloadOf(env, &cur) == nil && settings.ValuesHash(cur) == settings.ValuesHash(c.Settings)
			fmt.Printf("compiled now: %s\n", map[bool]string{true: "same values as the signed SETTINGS", false: "differs: the worker signs it within 30 s"}[same])
		}
	default:
		usage()
	}
}
