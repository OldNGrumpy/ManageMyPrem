// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build windows

// Package winsvc runs mmp-agent and mmp-executor as Windows services (LLD Client 2.2) with
// golang.org/x/sys/windows/svc, or in the foreground for tests, and gives services a log file (they have no
// console).
package winsvc

import (
	"context"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows/svc"
)

// Run calls main with a context that ends when the service is stopped (or on Ctrl+C in the foreground) and reports
// the service as stopped when main returns. A main error stops the service with exit code 1, so the SCM's recovery
// actions apply.
func Run(name string, main func(ctx context.Context) error) error {
	isSvc, err := svc.IsWindowsService()
	if err != nil || !isSvc {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		return main(ctx)
	}
	return svc.Run(name, &handler{main: main})
}

type handler struct {
	main func(ctx context.Context) error
}

func (h *handler) Execute(_ []string, req <-chan svc.ChangeRequest, st chan<- svc.Status) (bool, uint32) {
	st <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- h.main(ctx) }()
	st <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case err := <-done:
			if err != nil {
				log.Printf("stopped: %v", err)
				return true, 1
			}
			return false, 0
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				st <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				st <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case <-done:
				case <-time.After(15 * time.Second):
				}
				return false, 0
			}
		}
	}
}

// LogFile opens dir\name for appending (rotated to name.1 above 10 MiB at start) and returns it as the log output,
// also writing to stderr when there is one.
func LogFile(dir, name string) io.Writer {
	p := filepath.Join(dir, name)
	if fi, err := os.Stat(p); err == nil && fi.Size() > 10<<20 {
		os.Rename(p, p+".1")
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return os.Stderr
	}
	if isSvc, _ := svc.IsWindowsService(); isSvc {
		return f
	}
	return io.MultiWriter(f, os.Stderr)
}
