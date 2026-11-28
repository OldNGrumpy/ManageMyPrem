// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build windows

// mmp-agent on Windows (LLD Client 2.2, 4), service MMPAgent as NT SERVICE\MMPAgent:
//
//	mmp-agent [--trust C:\ProgramData\MMP\trust.json] [--identity C:\ProgramData\MMP\agent]
//
// The identity directory holds tls.key, tls.crt, chain.crt and agent.json; without them the agent enrolls with the
// token the installer left in enroll-token (LLD Client 2.3, 3). Since slice 12 the TLS key is a CNG key the executor
// creates (TPM, else the software KSP; tls.keyref names it, N173); an older key file moves into CNG at the next
// renewal (or now: a file renew-now in the identity directory and a restart). The agent talks to the executor over \\.\pipe\mmp-executor and checks that the
// pipe's owner is the MMPExecutor service SID (5.9, W2). It logs to <data>\logs\agent\agent.log.
package main

import (
	"context"
	"flag"
	"log"
	"os"
	"path/filepath"

	"mmp/client/agent"
	"mmp/client/internal/winpipe"
	"mmp/client/internal/winsvc"
	"mmp/client/trust"
)

func main() {
	trustPath := flag.String("trust", `C:\ProgramData\MMP\trust.json`, "trust file")
	identity := flag.String("identity", `C:\ProgramData\MMP\agent`, "TLS identity directory")
	pipe := flag.String("pipe", `\\.\pipe\mmp-executor`, "executor IPC pipe")
	flag.Parse()
	logger := log.New(winsvc.LogFile(filepath.Join(filepath.Dir(*identity), "logs", "agent"), "agent.log"), "mmp-agent: ", log.LstdFlags|log.LUTC)
	log.SetOutput(logger.Writer())
	err := winsvc.Run("MMPAgent", func(ctx context.Context) error {
		tf, err := trust.Load(*trustPath)
		if err != nil {
			return err
		}
		execSID, err := winpipe.ServiceSID("MMPExecutor")
		if err != nil {
			return err
		}
		ipc := &agent.IPC{Path: *pipe, ExecutorSID: execSID}
		host, _ := os.Hostname()
		id, err := (&agent.Enrollment{Trust: tf, Dir: *identity, IPC: ipc, Log: logger, Hostname: host, OSFamily: "windows"}).Run(ctx)
		if err != nil {
			return nil // stopping
		}
		a := &agent.Agent{Trust: tf, ID: id, IPC: ipc, Log: logger, Dir: *identity}
		logger.Printf("agent %s for device %s, server %s", agent.Version, id.DeviceID, tf.AgentURL)
		a.Run(ctx)
		return nil
	})
	if err != nil {
		logger.Print(err)
		os.Exit(1)
	}
}
