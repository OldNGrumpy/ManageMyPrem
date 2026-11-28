// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"mmp/server/internal/ingest"
	"mmp/server/internal/publish"
	"mmp/server/internal/recovery"
)

// restoreCmd is mmp-admin restore (LLD Server 11.4 step 1): after the database was restored from a backup and
// migrated, the server enters recovery mode.
func restoreCmd(ctx context.Context, args []string) {
	fs := flag.NewFlagSet("restore", flag.ExitOnError)
	cfgPath := fs.String("config", "/etc/mmp/server.json", "config")
	note := fs.String("note", "", "what was restored (e.g. the backup's name and time)")
	fs.Parse(args)
	_, d := openDB(*cfgPath)
	if err := recovery.Start(ctx, d, "admin:"+os.Getenv("USER"), *note); err != nil {
		die(err)
	}
	fmt.Println("recovery mode: devices report their held versions and upload their held objects; results are quarantined;")
	fmt.Println("inventory, logs, health, renewal and enrollment wait; the workers pause. Follow it with: mmp-admin recovery status")
}

// recoveryCmd is mmp-admin recovery status|reconcile|finish (11.4 steps 2-4).
func recoveryCmd(ctx context.Context, sub string, args []string) {
	fs := flag.NewFlagSet("recovery "+sub, flag.ExitOnError)
	cfgPath := fs.String("config", "/etc/mmp/server.json", "config")
	asJSON := fs.Bool("json", false, "status: JSON")
	partial := fs.Bool("accept-partial", false, "finish: even though fewer than 95% of active devices reported (after a timeout)")
	fs.Parse(args)
	cfg, d := openDB(*cfgPath)
	in := &ingest.Ingester{DB: d, InstallationID: cfg.InstallationID}
	svc := &recovery.Service{DB: d, InstallationID: cfg.InstallationID, Ingest: in,
		Importer: &publish.Importer{DB: d, InstallationID: cfg.InstallationID, TrustRoots: cfg.TrustRootKeyIDs}}
	actor := "admin:" + os.Getenv("USER")
	status := func() {
		st, err := svc.GetStatus(ctx)
		if err != nil {
			die(err)
		}
		if *asJSON {
			json.NewEncoder(os.Stdout).Encode(st)
			return
		}
		mode := "normal mode"
		if st.Active {
			mode = "RECOVERY MODE since " + st.StartedAt
		}
		fmt.Printf("%s\n  devices: %d active, %d reported since the restore, %d uploaded their held objects\n", mode, st.Devices, st.Reported, st.Uploaded)
		fmt.Printf("  versions in the DB:   POLICY %d, BASELINE %d, CATALOG %d, REVOCATION %d\n", st.DBVersions["POLICY"], st.DBVersions["BASELINE"],
			st.DBVersions["CATALOG"], st.DBVersions["REVOCATION"])
		fmt.Printf("  highest held by a device: POLICY %d, BASELINE %d, CATALOG %d, REVOCATION %d\n", st.DeviceVersions["POLICY"],
			st.DeviceVersions["BASELINE"], st.DeviceVersions["CATALOG"], st.DeviceVersions["REVOCATION"])
		objs, _ := json.Marshal(st.Objects)
		fmt.Printf("  uploaded objects by state %s\n  quarantined results %d, non-final jobs %d, recovery certificates %d\n", objs, st.Quarantined,
			st.NonFinalJobs, st.RecoveryCerts)
		if len(st.Missing) == 0 {
			fmt.Println("  the DB holds every version the devices reported")
		} else {
			fmt.Printf("  MISSING (finish refuses until the DB holds them):\n    %s\n", strings.Join(st.Missing, "\n    "))
		}
		for _, r := range st.Refused {
			fmt.Printf("  not imported: %s\n", r)
		}
	}
	switch sub {
	case "status":
		status()
	case "reconcile":
		n, err := svc.Reconcile(ctx, false)
		if err != nil {
			die(err)
		}
		fmt.Printf("%d uploaded objects imported now\n", n)
		status()
	case "finish":
		res, err := svc.Finish(ctx, actor, *partial)
		if err != nil {
			die(err)
		}
		fmt.Printf("recovery finished: %d quarantined results promoted, %d still quarantined (unresolved), %d jobs now unknown, %d recovery certificates active, %d checkpoint parts imported\n",
			res.Promoted, res.StillQuarantined, res.Unknown, res.Certificates, res.Checkpoints)
	default:
		usage()
	}
}
