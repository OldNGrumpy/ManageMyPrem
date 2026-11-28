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
	"time"

	"mmp/server/internal/ingest"
	"mmp/server/internal/logquery"
)

// logsCmd is mmp-admin logs query|gaps (LLD Server 12; the stored LOGBATCH entries, 4.4).
func logsCmd(ctx context.Context, sub string, args []string) {
	fs := flag.NewFlagSet("logs "+sub, flag.ExitOnError)
	cfgPath := fs.String("config", "/etc/mmp/server.json", "config")
	device := fs.String("device", "", "device ID, or its reported host name")
	since := fs.String("since", "24h", "query: from (a duration back from now, RFC 3339, \"YYYY-MM-DD HH:MM\" UTC, or Unix seconds)")
	until := fs.String("until", "", "query: to (same forms; default now)")
	level := fs.String("level", "", "query: minimum level (debug, info, warning, error, critical)")
	text := fs.String("text", "", "query: the message contains this text (case-insensitive)")
	source := fs.String("source", "", "query: source prefix, e.g. journald or eventlog:System")
	limit := fs.Int("limit", 100, "query: at most this many entries, newest first")
	asJSON := fs.Bool("json", false, "query: JSON lines")
	fs.Parse(args)
	_, d := openDB(*cfgPath)
	now := time.Now()
	devID, err := logquery.ResolveDevice(ctx, d, *device)
	if err != nil {
		die(err)
	}
	switch sub {
	case "query":
		from, err := logquery.ParseWhen(*since, now)
		if err != nil {
			die(err)
		}
		to := now.Unix()
		if *until != "" {
			if to, err = logquery.ParseWhen(*until, now); err != nil {
				die(err)
			}
		}
		es, err := logquery.Query(ctx, d, logquery.Filter{From: from, To: to, Device: devID, Level: *level, Source: *source, Text: *text, Limit: *limit})
		if err != nil {
			die(err)
		}
		enc := json.NewEncoder(os.Stdout)
		for _, e := range es {
			if *asJSON {
				enc.Encode(map[string]any{"ts": e.TS, "device_id": e.DeviceID, "host": e.Host, "level": e.Level, "source": e.Source, "message": e.Message,
					"fields": json.RawMessage(e.Fields), "batch_seq": e.BatchSeq})
				continue
			}
			fmt.Printf("%s  %-12s %-8s %-22s %s\n", time.Unix(e.TS, 0).UTC().Format("2006-01-02 15:04:05Z"), e.Host, e.Level, e.Source, strings.ReplaceAll(e.Message, "\n", " ⏎ "))
			if e.Fields != "{}" {
				fmt.Printf("%54s%s\n", "", e.Fields)
			}
		}
		if len(es) == 0 && !*asJSON {
			fmt.Println("no log entries match")
		}
	case "gaps":
		if devID == "" {
			die(errors.New("logs gaps --device ID|HOST"))
		}
		gaps, top, err := ingest.Gaps(ctx, d, devID, 1000)
		if err != nil {
			die(err)
		}
		var retired, batches, dropped, droppedCount int64
		d.QueryRowContext(ctx, "SELECT log_retired_seq FROM devices WHERE device_id = ?", devID).Scan(&retired)
		d.QueryRowContext(ctx, "SELECT COUNT(*), COALESCE(SUM(dropped), 0), COALESCE(SUM(dropped_count), 0) FROM log_batches WHERE device_id = ?", devID).
			Scan(&batches, &dropped, &droppedCount)
		fmt.Printf("device %s: %d batches stored, highest seq %d, retired up to %d\n  dropped at the daily cap %d, by the outbox cap %d\n",
			devID, batches, top, retired, dropped, droppedCount)
		if len(gaps) == 0 {
			fmt.Println("  no missing log batches")
		} else {
			fmt.Printf("  missing log batches (%d): %v\n", len(gaps), gaps)
		}
	default:
		usage()
	}
}
