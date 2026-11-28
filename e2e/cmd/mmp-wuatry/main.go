// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build windows

// mmp-wuatry is a LAB-ONLY probe for the wua.scan action (LLD Client 8.5), not part of the client: run as SYSTEM
// (a one-shot scheduled task), it runs the action exactly as the executor does, with the helper of the given
// mmp-executor.exe, checks the result object with schema.Structured and writes the outcome as JSON. For hosts that
// aren't enrolled (a WSUS client) or whose record isn't signed yet.
//
//	mmp-wuatry -exe C:\mmp-3a\mmp-executor-3b.exe -out C:\mmp-3a\wuatry.json [-mode respect|mmp]
package main

import (
	"context"
	"encoding/json"
	"flag"
	"os"

	"mmp/client/actions"
	"mmp/client/actions/wua"
	"mmp/common/schema"
)

func main() {
	exe := flag.String("exe", `C:\mmp-3a\mmp-executor-3b.exe`, "mmp-executor with wua-helper")
	out := flag.String("out", `C:\mmp-3a\wuatry.json`, "report")
	mode := flag.String("mode", "respect", "respect or mmp")
	flag.Parse()
	a := &wua.Action{Name: "wua.scan", Exe: *exe, Mode: func() string { return *mode }}
	o := a.Run(context.Background(), actions.Request{Action: "wua.scan", RunID: "wuatry", TimeoutS: 3600})
	rep := map[string]any{"outcome": o}
	if o.Structured != nil {
		code, path := schema.Structured("wua.scan", o.Structured)
		rep["schema"] = string(code) + " " + path
	}
	b, _ := json.MarshalIndent(rep, "", "  ")
	os.WriteFile(*out, b, 0o644)
}
