// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package agentapi

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"time"

	"mmp/server/internal/config"
	"mmp/server/internal/enroll"
	"mmp/server/internal/ingest"
	"mmp/server/internal/longpoll"
	"mmp/server/internal/publish"
	"mmp/server/internal/recovery"
)

// New builds the agent API server for a config.
func New(cfg *config.Config, d *sql.DB, logger *log.Logger, svc *enroll.Service) *Server {
	flag := &recovery.Flag{DB: d}
	in := &ingest.Ingester{DB: d, InstallationID: cfg.InstallationID, Log: logger, Recovery: flag.On}
	return &Server{DB: d, InstallationID: cfg.InstallationID, NodeID: cfg.NodeID, Hub: longpoll.NewHub(),
		Ingest: in, Log: logger, Enroll: svc, Now: time.Now, RedeliverAfter: 10 * time.Minute, Recovery: flag,
		RecoverySvc: &recovery.Service{DB: d, InstallationID: cfg.InstallationID, Ingest: in,
			Importer: &publish.Importer{DB: d, InstallationID: cfg.InstallationID, TrustRoots: cfg.TrustRootKeyIDs}}}
}

// Serve listens on addr until ctx ends (TLS terminated here, LLD Server 3.2).
func (s *Server) Serve(ctx context.Context, ln net.Listener, certFile, keyFile, deviceCAFile string) error {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return err
	}
	pem, err := os.ReadFile(deviceCAFile)
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return errors.New("agentapi: no device CA certificate in " + deviceCAFile)
	}
	srv := &http.Server{Handler: s.Handler(), TLSConfig: s.TLSConfig(cert, pool), ReadHeaderTimeout: 10 * time.Second,
		ErrorLog: s.Log, BaseContext: func(net.Listener) context.Context { return ctx }}
	go s.Hub.Tail(ctx, s.DB, s.Log)
	go func() {
		<-ctx.Done()
		sh, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(sh)
	}()
	err = srv.Serve(tls.NewListener(ln, srv.TLSConfig))
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
