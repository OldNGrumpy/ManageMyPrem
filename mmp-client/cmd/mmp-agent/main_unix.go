// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build !windows

// mmp-agent (LLD Client 1, 3, 4):
//
//	mmp-agent [--trust /etc/mmp/trust.json] [--identity /var/lib/mmp-agent] [--socket /run/mmp/executor.sock]
//
// The identity directory holds tls.key, tls.crt, chain.crt and agent.json. Without them the agent enrolls with the
// token the installer left in enroll-token (LLD Client 2.3, 3) and waits for approval.
package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"

	"mmp/client/agent"
	"mmp/client/platform"
	"mmp/client/trust"
)

func main() {
	trustPath := flag.String("trust", "/etc/mmp/trust.json", "trust file")
	identity := flag.String("identity", "/var/lib/mmp-agent", "TLS identity directory")
	socket := flag.String("socket", "/run/mmp/executor.sock", "executor IPC socket")
	flag.Parse()
	logger := log.New(os.Stderr, "mmp-agent: ", log.LstdFlags|log.LUTC)
	tf, err := trust.Load(*trustPath)
	if err != nil {
		logger.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	ipc := &agent.IPC{Path: *socket, ExecutorUID: 0}
	host, _ := os.Hostname()
	osFamily, _ := platform.OSRelease()
	id, err := (&agent.Enrollment{Trust: tf, Dir: *identity, IPC: ipc, Log: logger, Hostname: host, OSFamily: osFamily}).Run(ctx)
	if err != nil {
		return
	}
	a := &agent.Agent{Trust: tf, ID: id, IPC: ipc, Log: logger, Dir: *identity}
	logger.Printf("agent %s for device %s, server %s", agent.Version, id.DeviceID, tf.AgentURL)
	a.Run(ctx)
}
