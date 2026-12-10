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
	"log"
	"os"
	"strconv"
	"strings"

	"mmp/server/internal/notify"
)

// notifyCmd is mmp-admin notify status|test|recipient|outbox (docs/notifications.md): set up and check e-mail
// notifications before (or next to) the GUI.
func notifyCmd(ctx context.Context, sub string, args []string) {
	if sub == "recipient" {
		if len(args) < 1 {
			die(errors.New("notify recipient add|list|update|disable|enable"))
		}
		sub, args = "recipient "+args[0], args[1:]
	}
	fs := flag.NewFlagSet("notify "+sub, flag.ExitOnError)
	cfgPath := fs.String("config", "/etc/mmp/server.json", "config")
	to := fs.String("to", "", "test: the address to send the test mail to")
	addr := fs.String("address", "", "recipient add: the address")
	minSev := fs.String("min-severity", "", "recipient add|update: the lowest severity mailed (warning, error, high, critical); default warning")
	note := fs.String("note", "", "recipient add|update: a note")
	allKinds := fs.Bool("all-kinds", false, "recipient update: every kind (clears --kind)")
	state := fs.String("state", "", "outbox: queued, sent or failed (default all)")
	limit := fs.Int("limit", 20, "outbox: at most this many mails, newest first")
	asJSON := fs.Bool("json", false, "list, outbox, status: JSON")
	var kinds multi
	fs.Var(&kinds, "kind", "recipient add|update: only this alert kind (repeat; default every kind)")
	fs.Parse(args)
	cfg, d := openDB(*cfgPath)
	actor := "admin:" + os.Getenv("USER")
	svc := notify.New(cfg, d, log.New(io.Discard, "", 0)) // errors are printed by die
	recipient := func() int64 {
		if fs.NArg() != 1 {
			die(fmt.Errorf("notify %s ADDRESS|ID", sub))
		}
		if id, err := strconv.ParseInt(fs.Arg(0), 10, 64); err == nil {
			return id
		}
		r, err := notify.FindRecipient(ctx, d, fs.Arg(0))
		if err != nil {
			die(err)
		}
		return r.ID
	}
	switch sub {
	case "status":
		st := svc.Status()
		if *asJSON {
			json.NewEncoder(os.Stdout).Encode(st)
			return
		}
		if !st.Configured {
			fmt.Println("e-mail notifications: off (no notify.smtp in the config)")
			return
		}
		fmt.Printf("e-mail notifications: on\nserver: %s:%d, tls %s, auth %s", st.Host, st.Port, st.TLS, st.Auth)
		if st.Username != "" {
			fmt.Printf(" (%s)", st.Username)
		}
		fmt.Printf("\nfrom: %s\nGUI links: %s\n", st.From, orDash(st.GUIURL))
	case "test":
		if *to == "" {
			die(errors.New("notify test --to ADDRESS"))
		}
		if err := svc.SendTest(ctx, actor, *to); err != nil {
			die(err)
		}
		fmt.Printf("test mail to %s accepted by %s\n", strings.TrimSpace(*to), cfg.Notify.SMTP.Host)
	case "recipient add":
		if *addr == "" && fs.NArg() == 1 {
			*addr = fs.Arg(0)
		}
		id, err := notify.AddRecipient(ctx, d, actor, notify.RecipientInput{Address: *addr, MinSeverity: *minSev, Kinds: kinds, Note: *note})
		if err != nil {
			die(err)
		}
		fmt.Printf("recipient %d added: %s\n", id, strings.TrimSpace(*addr))
	case "recipient update":
		id := recipient()
		r, err := notify.GetRecipient(ctx, d, id)
		if err != nil {
			die(err)
		}
		in := notify.RecipientInput{MinSeverity: r.MinSeverity, Kinds: r.Kinds, Note: r.Note}
		fs.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "min-severity":
				in.MinSeverity = *minSev
			case "note":
				in.Note = *note
			case "kind":
				in.Kinds = kinds
			case "all-kinds":
				in.Kinds = nil
			}
		})
		if *allKinds && len(kinds) > 0 {
			die(errors.New("--all-kinds or --kind, not both"))
		}
		if err := notify.UpdateRecipient(ctx, d, actor, id, in); err != nil {
			die(err)
		}
		fmt.Printf("recipient %d updated\n", id)
	case "recipient disable", "recipient enable":
		id := recipient()
		if err := notify.SetRecipientEnabled(ctx, d, actor, id, sub == "recipient enable"); err != nil {
			die(err)
		}
		fmt.Printf("recipient %d %sd\n", id, strings.TrimPrefix(sub, "recipient "))
	case "recipient list":
		rs, err := notify.ListRecipients(ctx, d)
		if err != nil {
			die(err)
		}
		if *asJSON {
			json.NewEncoder(os.Stdout).Encode(rs)
			return
		}
		fmt.Printf("%-5s %-40s %-8s %-9s %-30s %s\n", "ID", "ADDRESS", "ENABLED", "MIN", "KINDS", "NOTE")
		for _, r := range rs {
			k := "all"
			if len(r.Kinds) > 0 {
				k = strings.Join(r.Kinds, ",")
			}
			fmt.Printf("%-5d %-40s %-8t %-9s %-30s %s\n", r.ID, r.Address, r.Enabled, r.MinSeverity, k, r.Note)
		}
	case "outbox":
		ms, err := notify.ListOutbox(ctx, d, *state, *limit)
		if err != nil {
			die(err)
		}
		if *asJSON {
			json.NewEncoder(os.Stdout).Encode(ms)
			return
		}
		fmt.Printf("%-6s %-16s %-7s %-30s %-3s %s\n", "ID", "CREATED (UTC)", "STATE", "TO", "TRY", "SUBJECT / LAST ERROR")
		for _, m := range ms {
			fmt.Printf("%-6d %-16s %-7s %-30s %-3d %s\n", m.ID, m.CreatedAt.Format("2006-01-02 15:04"), m.State, m.Address, m.Attempts, m.Subject)
			if m.LastError != "" {
				fmt.Printf("%69s%s\n", "", m.LastError)
			}
		}
	default:
		die(errors.New("notify status | test --to ADDRESS | recipient add|list|update|disable|enable | outbox"))
	}
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
