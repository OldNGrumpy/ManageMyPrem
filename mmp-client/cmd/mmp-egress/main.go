// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build linux

// mmp-egress (LLD Client 7), artifact and repo modes: the CONNECT proxy on 127.0.0.1:8458 and the root-only control socket
// /run/mmp-egress/ctl.sock. Runs as the mmp-egress account (unit mmp-egress.service).
//
//	mmp-egress [--listen 127.0.0.1:8458] [--control /run/mmp-egress/ctl.sock]
package main

import (
	"context"
	"flag"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"mmp/client/egress"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:8458", "proxy address (loopback)")
	control := flag.String("control", "/run/mmp-egress/ctl.sock", "control socket (root only)")
	flag.Parse()
	logger := log.New(os.Stderr, "mmp-egress: ", log.LstdFlags|log.LUTC)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	d := &net.Dialer{Timeout: 10 * time.Second}
	p := &egress.Proxy{Log: logger, Owner: egress.SockDiag, CgroupOf: egress.UnitCgroupID, Now: time.Now,
		Resolve: func(ctx context.Context, h string) ([]net.IP, error) {
			addrs, err := net.DefaultResolver.LookupIPAddr(ctx, h)
			out := make([]net.IP, 0, len(addrs))
			for _, a := range addrs {
				out = append(out, a.IP)
			}
			return out, err
		},
		Dial: func(ctx context.Context, addr string) (net.Conn, error) { return d.DialContext(ctx, "tcp", addr) }}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		logger.Fatal(err)
	}
	go func() {
		if err := p.ServeControl(ctx, *control); err != nil {
			logger.Fatal(err)
		}
	}()
	logger.Printf("artifact and repo modes on %s, control %s", ln.Addr(), *control)
	if err := p.Serve(ctx, ln); err != nil {
		logger.Fatal(err)
	}
}
