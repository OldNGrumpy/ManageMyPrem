// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"mmp/server/internal/ca"
	"mmp/server/internal/enroll"
)

func ts(t int64) string { return time.Unix(t, 0).UTC().Format("2006-01-02 15:04 UTC") }

// pkiCmd is mmp-admin pki init (LLD Server 3.2, 3.3): the server TLS CA, the server certificate for the public names
// and the device CA, as key files in DIR (0600), never overwritten.
func pkiCmd(args []string) {
	if len(args) < 1 || args[0] != "init" {
		usage()
	}
	fs := flag.NewFlagSet("pki init", flag.ExitOnError)
	out := fs.String("out", "/etc/mmp/pki", "directory")
	var names multi
	fs.Var(&names, "name", "server name (repeat): the agent, enrollment and admin listeners' certificate")
	fs.Parse(args[1:])
	if len(names) == 0 {
		die(errors.New("--name required"))
	}
	if err := ca.InitPKI(*out, names); err != nil {
		die(err)
	}
	c, _ := ca.ReadCert(*out + "/tls-ca.crt")
	fmt.Printf("PKI written to %s (tls-ca, server for %s, device-ca)\nserver TLS CA pin %s: give it to the installers with trust.json\n",
		*out, strings.Join(names, ", "), ca.SPKIDigest(c))
}

// enrollCmd is mmp-admin enroll token create|list|revoke and enroll list|approve|reject (LLD Server 5.1).
func enrollCmd(ctx context.Context, args []string) {
	if len(args) < 1 {
		usage()
	}
	sub, rest := args[0], args[1:]
	if sub == "token" {
		if len(rest) < 1 {
			usage()
		}
		sub, rest = "token "+rest[0], rest[1:]
	}
	fs := flag.NewFlagSet("enroll "+sub, flag.ExitOnError)
	cfgPath := fs.String("config", "/etc/mmp/server.json", "config")
	asJSON := fs.Bool("json", false, "list: JSON")
	ttl := fs.Duration("expires", enroll.TokenTTL, "token create: lifetime (at most 720h)")
	note := fs.String("note", "", "token create: a note shown in the list")
	state := fs.String("state", "pending", "list: pending, approved, issued, rejected, expired or all")
	var classes multi
	fs.Var(&classes, "class", "token create: proposed class; approve: the device's class (repeat; default the token's)")
	fs.Parse(rest)
	_, d := openDB(*cfgPath)
	svc := &enroll.Service{DB: d}
	actor := "admin:" + os.Getenv("USER")
	out := func(v any) {
		b, _ := json.MarshalIndent(v, "", "  ")
		fmt.Println(string(b))
	}
	arg := func() string {
		if fs.NArg() != 1 {
			die(fmt.Errorf("enroll %s needs one argument", sub))
		}
		return fs.Arg(0)
	}
	switch sub {
	case "token create":
		tok, t, err := svc.CreateToken(ctx, actor, *ttl, classes, *note)
		if err != nil {
			die(err)
		}
		fmt.Printf("token (shown once, single use, until %s; hash %s):\n%s\n", ts(t.ExpiresAt), t.Hash[:16], tok)
	case "token list":
		l, err := svc.ListTokens(ctx)
		if err != nil {
			die(err)
		}
		if *asJSON {
			out(l)
			return
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "HASH\tSTATE\tEXPIRES\tCLASSES\tFAILED\tCREATED BY\tNOTE")
		for _, t := range l {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\t%s\n", t.Hash[:16], t.State, ts(t.ExpiresAt), strings.Join(t.Classes, ","), t.Attempts, t.CreatedBy, t.Note)
		}
		tw.Flush()
	case "token revoke":
		h, err := svc.RevokeToken(ctx, arg(), actor)
		if err != nil {
			die(err)
		}
		fmt.Printf("token %s revoked\n", h[:16])
	case "list":
		st := *state
		if st == "all" {
			st = ""
		}
		l, err := svc.List(ctx, st)
		if err != nil {
			die(err)
		}
		if *asJSON {
			out(l)
			return
		}
		if len(l) == 0 {
			fmt.Println("no enrollments")
			return
		}
		enrollTable(os.Stdout, l)
	case "approve":
		a, err := svc.Approve(ctx, arg(), classes, actor)
		if err != nil {
			die(err)
		}
		what := "new device"
		if a.Reenrollment {
			what = "re-enrollment of device"
		}
		fmt.Printf("approved: %s %s, record version %d, classes %s\nan approver signs the record: mmp-approve sign-record %s\n",
			what, a.DeviceID, a.RecordVersion, strings.Join(a.Classes, ","), a.DeviceID)
	case "reject":
		if err := svc.Reject(ctx, arg(), actor); err != nil {
			die(err)
		}
		fmt.Printf("enrollment %s rejected\n", fs.Arg(0))
	default:
		usage()
	}
}

// enrollTable is the pending view (5.1 step 3): everything but the token creator is reported by the device.
func enrollTable(w io.Writer, l []enroll.Enrollment) {
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "ENROLLMENT\tSTATE\tHOSTNAME (reported)\tOS (reported)\tSOURCE IP\tEXECUTOR KEY\tREQUESTED\tTOKEN BY\tCLASSES\tDEVICE")
	for _, e := range l {
		dev := e.DeviceID
		if dev == "" && e.ExistingID != "" {
			dev = "re-enrolls " + e.ExistingID
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s (%s)\t%s\t%s\t%s\t%s\n", e.ID, e.State, e.Hostname, e.OSFamily, e.SourceIP, e.ExecutorKeyID,
			e.ExecutorAlg, ts(e.CreatedAt), e.TokenCreator, strings.Join(e.Classes, ","), dev)
	}
	tw.Flush()
}
