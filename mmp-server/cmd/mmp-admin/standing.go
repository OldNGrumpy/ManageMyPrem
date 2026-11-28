// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"mmp/common/payload"
	"mmp/server/internal/db"
	"mmp/server/internal/jobs"
	"mmp/server/internal/keys"
	"mmp/server/internal/opsview"
	"mmp/server/internal/scheduler"
	"mmp/server/internal/settings"
	"mmp/server/internal/standingstore"
)

// standingCmd is mmp-admin standing create|list|show|revoke (LLD Server 7.6; list/show N298): the draft an approver then signs with
// mmp-approve (hardened mode: 2 distinct approvers).
func standingCmd(ctx context.Context, sub string, args []string) {
	fs := flag.NewFlagSet("standing "+sub, flag.ExitOnError)
	cfgPath := fs.String("config", "/etc/mmp/server.json", "config")
	file := fs.String("file", "", "create: the STANDING_APPROVAL payload as JSON (Common 5.10); standing_id and valid_from default to new/now")
	days := fs.Int64("days", 0, "create: valid_until = valid_from + days (at most 90), instead of valid_until in the file")
	asJSON := fs.Bool("json", false, "list/show: JSON")
	stateFilter := fs.String("state", "", "list: only this state (pending, active, not_yet_valid, expired, revoked)")
	fs.Parse(args)
	cfg, d := openDB(*cfgPath)
	st := &standingstore.Store{DB: d, InstallationID: cfg.InstallationID, Now: time.Now}
	views := &opsview.Views{DB: d, Now: time.Now}
	actor := "admin:" + os.Getenv("USER")
	arg := func() string {
		if fs.NArg() != 1 {
			die(fmt.Errorf("standing %s STANDING_ID", sub))
		}
		return fs.Arg(0)
	}
	switch sub {
	case "create":
		if *file == "" {
			die(errors.New("standing create --file PAYLOAD.json [--days N]"))
		}
		b, err := os.ReadFile(*file)
		if err != nil {
			die(err)
		}
		var sa payload.StandingApproval
		dec := json.NewDecoder(strings.NewReader(string(b)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&sa); err != nil {
			die(fmt.Errorf("--file: %w", err))
		}
		if sa.ValidFrom == 0 {
			sa.ValidFrom = time.Now().Unix()
		}
		if *days > 0 {
			sa.ValidUntil = sa.ValidFrom + *days*86400
		}
		r, warnings, err := st.Create(ctx, sa, actor)
		if err != nil {
			die(err)
		}
		for _, w := range warnings {
			fmt.Printf("WARNING: %s\n", w)
		}
		fmt.Printf("standing approval %s created (pending), digest %s\nan approver signs it: mmp-approve approve %s\n", r.StandingID, r.Digest, r.StandingID)
	case "list":
		rs, err := views.Standing(ctx, *stateFilter)
		if err != nil {
			die(err)
		}
		if *asJSON {
			fmt.Println(opsview.JSON(rs))
			return
		}
		if len(rs) == 0 {
			fmt.Println("no standing approvals")
			return
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tSTATE\tSIGNED\tTODAY\tVALID FROM .. UNTIL (UTC)\tTASKS\tSCOPE\tCREATED BY\tPURPOSE")
		for _, r := range rs {
			fmt.Fprintf(tw, "%s\t%s\t%d of %d\t%d of %d\t%s .. %s\t%s\t%s\t%s\t%s\n", r.StandingID, r.State, r.Signatures, r.Required,
				r.UsedToday, r.MaxPerDay, utc(r.ValidFrom), utc(r.ValidUntil), strings.Join(r.Tasks, ","), r.Scope, r.CreatedBy, cut(r.Purpose, 60))
		}
		tw.Flush()
	case "show":
		v, err := views.StandingShow(ctx, arg())
		if err != nil {
			die(err)
		}
		if *asJSON {
			fmt.Println(opsview.JSON(v))
			return
		}
		fmt.Printf("standing approval %s\n  purpose     %s\n  state       %s (signatures %d of %d)\n  digest      %s\n", v.StandingID, v.Purpose,
			v.State, v.Signatures, v.Required, v.Digest)
		fmt.Printf("  valid       %s .. %s UTC\n  quota       %d jobs per device per UTC day (today: at most %d on one device)\n", utc(v.ValidFrom),
			utc(v.ValidUntil), v.MaxPerDay, v.UsedToday)
		fmt.Printf("  scope       %s\n", v.Scope)
		for _, d := range v.Devices {
			fmt.Printf("              device %s\n", d)
		}
		for _, t := range v.TaskList {
			c, _ := json.Marshal(t.ParamConstraints)
			digests := "every version"
			if len(t.TaskDigests) > 0 {
				digests = strings.Join(t.TaskDigests, ", ")
			}
			fmt.Printf("  task        %s (%s)\n              param_constraints %s\n", t.TaskID, digests, c)
		}
		if len(v.Windows) == 0 {
			fmt.Println("  windows     any maintenance window of the device's classes")
		} else {
			fmt.Printf("  windows     %s (the job must start inside one)\n", strings.Join(v.Windows, ", "))
		}
		fmt.Printf("  created by  %s\n", v.CreatedBy)
		if len(v.SignedBy) == 0 {
			fmt.Println("  signed by   nobody yet: an approver signs it with mmp-approve approve " + v.StandingID)
		}
		for _, sg := range v.SignedBy {
			fmt.Printf("  signed by   %s (%s) at %s\n", sg.User, sg.UserID, sg.At)
		}
		for _, x := range v.Schedules {
			fmt.Printf("  schedule    %s (%s, %s)\n", x.Name, x.ID, x.State)
		}
		for _, x := range v.Rollouts {
			fmt.Printf("  rollout     %s (%s, %s)\n", x.Name, x.ID, x.State)
		}
		if len(v.Schedules)+len(v.Rollouts) == 0 {
			fmt.Println("  used by     no schedule or rollout")
		}
		fmt.Println("  usage (UTC day, device, jobs; last 14 days):")
		if len(v.UsageDays) == 0 {
			fmt.Println("    none")
		}
		for _, u := range v.UsageDays {
			fmt.Printf("    %s  %-12s %s  %d of %d\n", u.Day, u.Host, u.DeviceID, u.Jobs, v.MaxPerDay)
		}
		fmt.Println("  recent jobs:")
		printJobs(v.RecentJobs)
	case "revoke":
		id := arg()
		if err := st.Revoke(ctx, id, actor); err != nil {
			die(err)
		}
		fmt.Printf("standing approval %s revoked on the server: no new jobs. Devices refuse it once a REVOCATION reaches them:\n"+
			"  mmp-admin export revocation --item standing_id:%s --reason ... (signed with mmp-sign, privileged catalog threshold)\n", id, id)
	default:
		usage()
	}
}

// scheduleCmd is mmp-admin schedule put|list|show|delete|run (LLD Server 9.1; list/show N298).
func scheduleCmd(ctx context.Context, sub string, args []string) {
	fs := flag.NewFlagSet("schedule "+sub, flag.ExitOnError)
	cfgPath := fs.String("config", "/etc/mmp/server.json", "config")
	name := fs.String("name", "", "put: schedule name")
	task := fs.String("task", "", "put: task digest (sha256:…)")
	rr := fs.String("rrule", "", "put: FREQ=DAILY|WEEKLY|MONTHLY;BYDAY=…;BYHOUR=…;BYMINUTE=… (MONTHLY: BYDAY=2TU)")
	tz := fs.String("tz", "UTC", "put: IANA time zone of the RRULE")
	win := fs.String("window", "", "put: maintenance window ID; each job runs from its occurrence to the window's end")
	validity := fs.Int64("validity", 3600, "put: each job's not_after − not_before, seconds (capped by --window)")
	standingID := fs.String("standing", "", "put: run the jobs under this standing approval")
	all := fs.Bool("all", false, "put: every active device")
	asJSON := fs.Bool("json", false, "list/show: JSON")
	var params, devs, tags, classes multi
	fs.Var(&params, "param", "put: name=value (repeat)")
	fs.Var(&devs, "device-id", "put: target device (repeat)")
	fs.Var(&tags, "tag", "put: devices with this admin tag (repeat)")
	fs.Var(&classes, "class", "put: devices with this class (repeat)")
	fs.Parse(args)
	cfg, d := openDB(*cfgPath)
	actor := "admin:" + os.Getenv("USER")
	switch sub {
	case "put":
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
		s, err := scheduler.Put(ctx, d, scheduler.Schedule{Name: *name, TaskDigest: *task, Params: p, RRule: *rr, TZ: *tz, WindowID: *win,
			ValidityS: *validity, StandingID: *standingID, Rule: settings.Rule{All: *all, DeviceIDs: devs, Tags: tags, Classes: classes}}, actor)
		if err != nil {
			die(err)
		}
		fmt.Printf("schedule %s (%s) saved; the scheduler plans its jobs every 5 min (or: mmp-admin schedule run)\n", s.Name, s.ID)
	case "list":
		rs, err := (&opsview.Views{DB: d, Now: time.Now}).Schedules(ctx)
		if err != nil {
			die(err)
		}
		if *asJSON {
			fmt.Println(opsview.JSON(rs))
			return
		}
		if len(rs) == 0 {
			fmt.Println("no schedules")
			return
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "NAME\tSCHEDULE ID\tTASK\tTARGETS\tWHEN\tWINDOW\tSTANDING APPROVAL\tNEXT\tLAST JOB\tPROBLEMS")
		for _, r := range rs {
			stand, win, last, when := "-", r.WindowID, "-", r.When
			if r.StandingID != "" {
				stand = r.StandingID + " (" + r.StandingState + ")"
			}
			if win == "" {
				win = "-"
			}
			if r.LastJob != nil {
				last = r.LastJob.JobID + " " + r.LastJob.State
			}
			if !r.Enabled {
				when += " (disabled)"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%d\n", r.Name, r.ScheduleID, r.Task, cut(r.Targets, 50), when, win, stand,
				r.Next, last, r.Problems)
		}
		tw.Flush()
		for _, r := range rs {
			if r.Problems > 0 {
				fmt.Printf("%s: %s\n", r.Name, r.ProblemText)
			}
		}
	case "show":
		if fs.NArg() != 1 {
			die(errors.New("schedule show NAME|ID"))
		}
		v, err := (&opsview.Views{DB: d, Now: time.Now}).ScheduleShow(ctx, fs.Arg(0))
		if err != nil {
			die(err)
		}
		if *asJSON {
			fmt.Println(opsview.JSON(v))
			return
		}
		pb, _ := json.Marshal(v.Params)
		fmt.Printf("schedule %s (%s)%s\n  task        %s %s params %s\n  targets     %s\n  when        %s  (%s)\n", v.Name, v.ScheduleID,
			map[bool]string{true: "", false: "  DISABLED"}[v.Enabled], v.Task, v.TaskDigest, pb, v.Targets, v.When, v.RRule)
		win := v.WindowID
		if win == "" {
			win = "none: each job is valid for " + fmt.Sprint(v.ValidityS) + " s"
		}
		fmt.Printf("  window      %s\n", win)
		if v.StandingID != "" {
			fmt.Printf("  standing    %s (%s)\n", v.StandingID, v.StandingState)
		} else {
			fmt.Println("  standing    none: change tasks wait for an approval per job")
		}
		fmt.Printf("  created by  %s\n  next 5:\n", v.CreatedBy)
		for _, n := range v.NextFive {
			fmt.Printf("    %s\n", n)
		}
		fmt.Printf("  last problems (%d):\n", v.Problems)
		if len(v.LastError) == 0 {
			fmt.Println("    none")
		}
		for _, p := range v.LastError {
			fmt.Printf("    %s\n", p)
		}
		fmt.Println("  jobs it created (newest first):")
		printJobs(v.Jobs)
	case "delete":
		if fs.NArg() != 1 {
			die(errors.New("schedule delete NAME"))
		}
		if err := scheduler.Delete(ctx, d, fs.Arg(0), actor); err != nil {
			die(err)
		}
		fmt.Printf("schedule %s deleted (its jobs stay)\n", fs.Arg(0))
	case "run":
		signer, err := keys.Open(cfg.Keys.Job, cfg.Keys.JobCredential)
		if err != nil {
			die(err)
		}
		e := &scheduler.Engine{DB: d, Creator: &jobs.Creator{DB: d, Signer: signer, InstallationID: cfg.InstallationID, Now: time.Now}, Now: time.Now}
		n, err := e.Tick(ctx)
		if err != nil {
			die(err)
		}
		fmt.Printf("%d jobs created\n", n)
	default:
		usage()
	}
}

func utc(t int64) string { return time.Unix(t, 0).UTC().Format("2006-01-02 15:04") }

func cut(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

func printJobs(js []opsview.JobRef) {
	if len(js) == 0 {
		fmt.Println("    none")
		return
	}
	for _, j := range js {
		fmt.Printf("    %s  %-12s %-17s not_before %s UTC  (%s)\n", j.JobID, j.Host, j.State, utc(j.NotBefore), j.Origin)
	}
}
