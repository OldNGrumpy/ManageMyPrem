// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// mmp-server: serve (agent API, enrollment listener, and the admin API when listen.admin is set), worker (job sweep, rollout engine) and migrate (LLD
// Server 2.1).
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"mmp/common/version"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"mmp/server/internal/adminapi"
	"mmp/server/internal/agentapi"
	"mmp/server/internal/artifacts"
	"mmp/server/internal/ca"
	"mmp/server/internal/config"
	"mmp/server/internal/db"
	"mmp/server/internal/enroll"
	"mmp/server/internal/enrollapi"
	"mmp/server/internal/gui"
	"mmp/server/internal/ingest"
	"mmp/server/internal/jobs"
	"mmp/server/internal/keys"
	"mmp/server/internal/notify"
	"mmp/server/internal/oidc"
	"mmp/server/internal/patchstate"
	"mmp/server/internal/recovery"
	"mmp/server/internal/replace"
	"mmp/server/internal/rollout"
	"mmp/server/internal/scheduler"
	"mmp/server/internal/settings"
	"mmp/server/internal/software"
	"mmp/server/internal/standingwatch"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: mmp-server serve|worker|migrate --config /etc/mmp/server.json")
		os.Exit(2)
	}
	cmd := os.Args[1]
	if cmd == "version" {
		fmt.Println("mmp-server", version.Product, version.SourceURL())
		return
	}
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	cfgPath := fs.String("config", "/etc/mmp/server.json", "config file")
	fs.Parse(os.Args[2:])
	logger := log.New(os.Stderr, "mmp-server "+cmd+": ", log.LstdFlags|log.LUTC)
	logger.Printf("mmp-server %s", version.Product)
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		logger.Fatal(err)
	}
	notify.SetServerZone(cfg.TimeZone) // summary_tz defaults to it
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if cmd == "migrate" { // the migration account (N154): db.migrate_dsn, else db.dsn
		mdsn, err := cfg.MigrateDSN()
		if err != nil {
			logger.Fatal(err)
		}
		if err := db.Migrate(ctx, mdsn); err != nil {
			logger.Fatal(err)
		}
		logger.Printf("schema at version %d; re-apply the grants (mmp-admin db grants) if the run-time account is restricted", db.Version())
		return
	}
	dsn, err := cfg.DSN()
	if err != nil {
		logger.Fatal(err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		logger.Fatal(err)
	}
	defer d.Close()
	switch cmd {
	case "serve", "worker":
	default:
		logger.Fatalf("unknown command %s", cmd)
	}
	if err := db.CheckVersion(ctx, d); err != nil {
		logger.Fatal(err)
	}
	if cmd == "worker" {
		// slice 7: leader lease and fencing (2.2); one worker per installation in slice 1.
		signer, err := keys.Open(cfg.Keys.Job, cfg.Keys.JobCredential)
		if err != nil {
			logger.Fatalf("job key (the rollout engine signs ring jobs): %v", err)
		}
		eng := &rollout.Engine{DB: d, Creator: &jobs.Creator{DB: d, Signer: signer, InstallationID: cfg.InstallationID, Now: time.Now},
			HealthMaxAgeS: cfg.Rollout.HealthMaxAgeMin * 60, Log: logger}
		// 6.2 settings role: recompiled for every device at least every 30 s (an unchanged result isn't signed again);
		// change-driven recompiles and the nightly full run come later (the slice-9 build notes).
		pub := &settings.Publisher{DB: d, Signer: signer, InstallationID: cfg.InstallationID, Now: time.Now}
		sched := &scheduler.Engine{DB: d, Creator: eng.Creator, Now: time.Now, Log: logger}
		// docs/patch-status.md: the scan after an install, wanted at RESULT intake.
		follow := &patchstate.FollowUps{DB: d, Creator: eng.Creator, Now: time.Now, Log: logger}
		// docs/patch-status.md: the alerts for a scan that is too old and for missing critical updates.
		patchAlerts := &patchstate.Alerter{DB: d, Now: time.Now, Log: logger}
		// docs/standing-renewal.md: the alerts for standing approvals that expire, and the hand-over of schedules and
		// rollouts to an active renewal.
		standingWatch := &standingwatch.Watcher{DB: d, Now: time.Now, Log: logger}
		// N385: the follow-up of a catalog that replaced task versions (schedules moved, old jobs cancelled, moved
		// schedules planned again), for imports whose path didn't run it (mmp-admin import without the job key, the
		// admin API) or that failed half-way.
		repl := &replace.Applier{DB: d, Canceller: &jobs.Canceller{DB: d, Signer: signer, InstallationID: cfg.InstallationID, Now: time.Now},
			Engine: sched, Log: logger}
		// 8.1 OIDC lifecycle: the group sync every 6 hours (providers with sync), OIDC users unseen for 90 days disabled.
		osvc := oidc.New(cfg.Auth.OIDC, d, nil, logger)
		// 3.6 retention role with its own account (N154): only it may delete raw logs.
		rd := d
		if cfg.DB.RetentionDSN != "" {
			rdsn, err := cfg.RetentionDSN()
			if err != nil {
				logger.Fatal(err)
			}
			if rd, err = db.Open(rdsn); err != nil {
				logger.Fatalf("retention account: %v", err)
			}
			defer rd.Close()
		}
		// docs/notifications.md: alerts by e-mail, every minute in a loop of its own, so a mail server that doesn't
		// answer (timeout_s) never holds up the rollouts and the sweep. Not configured, it only keeps the baseline.
		nsvc := notify.New(cfg, d, logger)
		if st := nsvc.Status(); st.Configured {
			logger.Printf("notify: e-mail through %s:%d (tls %s, auth %s) from %s", st.Host, st.Port, st.TLS, st.Auth, st.From)
		}
		go func() {
			t := time.NewTicker(time.Minute)
			defer t.Stop()
			for {
				if !recovery.Active(ctx, d) {
					if r, err := nsvc.Tick(ctx); err != nil {
						logger.Printf("notify: %v", err)
					} else if r.Alerts+r.Sent+r.Retried+r.Failed > 0 {
						logger.Printf("notify: %s", r)
					}
				}
				select {
				case <-ctx.Done():
					return
				case <-t.C:
				}
			}
		}()
		var lastSettings, lastSchedule, lastRetention, lastOIDC, lastPatchAlerts, lastStanding time.Time
		backfilled := false
		t := time.NewTicker(time.Duration(cfg.Rollout.TickS) * time.Second)
		defer t.Stop()
		for i := 0; ; i++ {
			if recovery.Active(ctx, d) { // 11.4: the workers are off while the restored DB is reconciled
				select {
				case <-ctx.Done():
					return
				case <-t.C:
				}
				continue
			}
			if !backfilled { // patch status (docs/patch-status.md): once per start, for devices that have no state yet
				backfilled = true
				if st, err := patchstate.Backfill(ctx, d); err != nil {
					logger.Printf("patch status backfill: %v", err)
				} else {
					logger.Printf("patch status backfill: %s", st)
				}
				if st, err := software.Backfill(ctx, d); err != nil {
					logger.Printf("installed software backfill: %v", err)
				} else {
					logger.Printf("installed software backfill: %s", st)
				}
			}
			if time.Since(lastSettings) >= 30*time.Second {
				lastSettings = time.Now()
				if n, err := pub.PublishAll(ctx); err != nil {
					logger.Printf("settings: %v", err)
				} else if n > 0 {
					logger.Printf("settings: %d devices got new SETTINGS", n)
				}
			}
			if time.Since(lastRetention) >= time.Hour { // 3.6 retention role: raw logs
				lastRetention = time.Now()
				for {
					n, err := ingest.PruneLogs(ctx, rd, time.Duration(cfg.Retention.LogDays)*24*time.Hour, 10000)
					if err != nil {
						logger.Printf("retention: %v", err)
					} else if n > 0 {
						logger.Printf("retention: %d log batches older than %d days removed", n, cfg.Retention.LogDays)
					}
					if err != nil || n < 10000 {
						break
					}
				}
				for { // installed-software history: the software_retention_s option (default 180 days), current versions stay
					pr, err := software.Prune(ctx, rd, time.Now(), 10000)
					if err != nil {
						logger.Printf("retention: installed software: %v", err)
						break
					}
					if pr.Total() > 0 {
						logger.Printf("retention: installed software history removed: %s", pr)
					}
					if pr.Changes < 10000 && pr.Versions < 10000 && pr.Jobs < 10000 {
						break
					}
				}
				for { // patch-status history: the patch_retention_s option (default 180 days), the current state stays
					pr, err := patchstate.Prune(ctx, rd, time.Now(), 10000)
					if err != nil {
						logger.Printf("retention: patch status: %v", err)
						break
					}
					if pr.Total() > 0 {
						logger.Printf("retention: patch-status history removed: %s", pr)
					}
					if !pr.Full(10000) {
						break
					}
				}
				// Outbox mails: sent after 30 days, given up after 90 (notify.KeepSent, KeepFailed); queued ones stay.
				if n, err := notify.PruneOutbox(ctx, rd, time.Now(), 10000); err != nil {
					logger.Printf("retention: outbox: %v", err)
				} else if n > 0 {
					logger.Printf("retention: %d old outbox mails removed", n)
				}
			}
			if time.Since(lastOIDC) >= oidc.SyncInterval {
				lastOIDC = time.Now()
				osvc.Sync(ctx)
				if n, err := oidc.DisableStale(ctx, d, time.Now()); err != nil {
					logger.Printf("oidc: stale users: %v", err)
				} else if n > 0 {
					logger.Printf("oidc: %d OIDC users unseen for 90 days disabled", n)
				}
			}
			if n, err := replace.Pending(ctx, d); err != nil {
				logger.Printf("replace: %v", err)
			} else if n > 0 {
				if o, err := repl.Apply(ctx, "worker"); err != nil {
					logger.Printf("replace: %v", err)
				} else if msg := o.Sentence(); msg != "" {
					logger.Printf("replace: %s", msg)
				}
			}
			if time.Since(lastSchedule) >= scheduler.Interval { // 9.1 scheduler role
				lastSchedule = time.Now()
				if n, err := sched.Tick(ctx); err != nil {
					logger.Printf("schedules: %v", err)
				} else if n > 0 {
					logger.Printf("schedules: %d jobs created", n)
				}
			}
			if i%2 == 0 {
				if n, err := jobs.Sweep(ctx, d, time.Now().Unix()); err != nil {
					logger.Printf("sweep: %v", err)
				} else if n > 0 {
					logger.Printf("sweep: %d jobs expired, lapsed or lost", n)
				}
			}
			if _, err := follow.Tick(ctx); err != nil { // scan after install, after the sweep ended stale scans; it logs each job
				logger.Printf("scan after install: %v", err)
			}
			if time.Since(lastPatchAlerts) >= time.Minute {
				lastPatchAlerts = time.Now()
				if r, x, err := patchAlerts.Tick(ctx); err != nil {
					logger.Printf("patch alerts: %v", err)
				} else if r+x > 0 {
					logger.Printf("patch alerts: %d raised, %d resolved", r, x)
				}
			}
			if time.Since(lastStanding) >= time.Minute {
				lastStanding = time.Now()
				if r, err := standingWatch.Tick(ctx); err != nil {
					logger.Printf("standing approvals: %v", err)
				} else if r.Raised+r.Resolved+r.Moved+r.Blocked > 0 {
					logger.Printf("standing approvals: %s", r)
				}
			}
			if n, err := enroll.Sweep(ctx, d, time.Now().Unix()); err != nil { // 5.1 step 6, 5.2
				logger.Printf("enrollment sweep: %v", err)
			} else if n > 0 {
				logger.Printf("enrollment sweep: %d enrollments expired or pending certificates revoked", n)
			}
			if err := eng.Tick(ctx); err != nil { // 9.2 rollout engine, after the sweep (R234 re-evaluation)
				logger.Printf("rollouts: %v", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}
	ln, err := net.Listen("tcp", cfg.Listen.Agent)
	if err != nil {
		logger.Fatal(err)
	}
	logger.Printf("agent API on %s", ln.Addr())
	// The device CA issues certificates at enrollment and renewal (5.1, 5.2). Without it on this node, enrollment
	// and renewal are off here.
	svc := &enroll.Service{DB: d, InstallationID: cfg.InstallationID}
	if cfg.TLS.PKIDir != "" {
		if dca, err := ca.LoadAuthorityCredential(cfg.TLS.PKIDir, "device-ca", cfg.TLS.DeviceCAKeyCredential); err == nil {
			svc.CA = dca
		} else {
			logger.Printf("device CA not loaded (%v): enrollment and renewal are off on this node", err)
		}
	}
	if cfg.Listen.Enroll != "off" && svc.CA != nil {
		eln, err := net.Listen("tcp", cfg.Listen.Enroll)
		if err != nil {
			logger.Fatal(err)
		}
		logger.Printf("enrollment listener on %s", eln.Addr())
		es := &enrollapi.Server{Svc: svc, Log: logger, RatePerMin: cfg.Enroll.RatePerMin, Recovery: (&recovery.Flag{DB: d}).On}
		go func() {
			if err := es.Serve(ctx, eln, cfg.TLS.Cert, cfg.TLS.Key); err != nil {
				logger.Fatal(err)
			}
		}()
	}
	if cfg.Listen.Admin != "" {
		aln, err := net.Listen("tcp", cfg.Listen.Admin)
		if err != nil {
			logger.Fatal(err)
		}
		as, err := adminapi.New(cfg, d, logger)
		if err == nil {
			// The GUI (12.2) on the same listener; it creates and cancels jobs with the job key when this node has it.
			g := &gui.Server{DB: d, Auth: as.Auth, Approvals: as.Approvals, Rollouts: as.Rollouts, Enroll: as.Enroll,
				InstallationID: cfg.InstallationID, TrustRoots: cfg.TrustRootKeyIDs, Origins: cfg.Admin.Origins, SourceURL: cfg.About.SourceURL, Log: logger,
				OIDC: oidc.New(cfg.Auth.OIDC, d, as.Auth, logger), Notify: notify.New(cfg, d, logger), RetentionAccount: cfg.DB.RetentionDSN != "", TimeZone: cfg.TimeZone}
			for _, p := range g.OIDC.Providers {
				logger.Printf("GUI: OIDC provider %s (%s), redirect %s", p.Cfg.Name, p.Cfg.Issuer, p.Cfg.RedirectURL)
			}
			if cfg.Keys.Job != "" || cfg.Keys.JobCredential != "" {
				if sg, kerr := keys.Open(cfg.Keys.Job, cfg.Keys.JobCredential); kerr == nil {
					g.Signer, as.Signer = sg, sg
				} else {
					logger.Printf("GUI: job key not loaded (%v): job create and cancel are off in the GUI", kerr)
				}
			}
			if err = g.Init(); err == nil {
				as.GUI = g.Handler()
				logger.Printf("GUI on %s (origins %v)", cfg.Listen.Admin, cfg.Admin.Origins)
			}
		}
		if err != nil {
			logger.Fatal(err)
		}
		logger.Printf("admin API on %s (RP ID %s, server name %s)", aln.Addr(), cfg.Admin.RPID, cfg.Admin.ServerName)
		go func() {
			if err := as.Serve(ctx, aln, cfg.Admin.Cert, cfg.Admin.Key); err != nil {
				logger.Fatal(err)
			}
		}()
	}
	store := &artifacts.Store{DB: d, Dir: cfg.Artifacts.Dir}
	if cfg.Listen.Artifacts != "off" {
		aln, err := net.Listen("tcp", cfg.Listen.Artifacts)
		if err != nil {
			logger.Fatal(err)
		}
		logger.Printf("artifact listener on %s (%s)", aln.Addr(), cfg.Artifacts.Dir)
		go func() {
			if err := store.ServeTLS(ctx, aln, cfg.TLS.Cert, cfg.TLS.Key, logger); err != nil {
				logger.Fatal(err)
			}
		}()
	}
	api := agentapi.New(cfg, d, logger, svc)
	api.Artifacts = store
	if err := api.Serve(ctx, ln, cfg.TLS.Cert, cfg.TLS.Key, cfg.TLS.DeviceCA); err != nil {
		logger.Fatal(err)
	}
}
