// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package agentapi serves the agent API on the mTLS listener (LLD Server 3.2, 5.5, 5.6; Common 10): GET /v1/work
// with the long poll, POST /v1/results and POST /v1/heartbeat in slice 1. /v1/inventory, /v1/logs and /v1/health
// are slice 6; /v1/renew slice 2; /v1/artifacts the Windows slices; /v1/held-objects and recovery mode slice 7.
package agentapi

import (
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"slices"
	"strconv"
	"time"

	"mmp/common/artifact"
	"mmp/common/baseline"
	"mmp/common/ids"
	"mmp/common/payload"
	"mmp/common/proto"
	"mmp/server/internal/artifacts"
	"mmp/server/internal/ca"
	"mmp/server/internal/db"
	"mmp/server/internal/enroll"
	"mmp/server/internal/ingest"
	"mmp/server/internal/jobs"
	"mmp/server/internal/longpoll"
	"mmp/server/internal/recovery"
	"mmp/server/internal/revstore"
	"mmp/server/internal/settings"
)

// Server is the agent API.
type Server struct {
	DB             *sql.DB
	InstallationID string
	NodeID         string
	Hub            *longpoll.Hub
	Ingest         *ingest.Ingester
	Enroll         *enroll.Service  // renewal (5.2); nil: /v1/renew answers 503
	Artifacts      *artifacts.Store // GET /v1/artifacts/{sha256} and artifact offers (slice 7); nil: neither
	Log            *log.Logger
	Now            func() time.Time
	// RedeliverAfter: a delivered job without a queued RESULT is sent again at most this often (5.5, D2).
	RedeliverAfter time.Duration
	// Recovery is the recovery-mode flag and its uploads (LLD Server 11.4, Common 10.4); nil: never in recovery.
	Recovery    *recovery.Flag
	RecoverySvc *recovery.Service
}

type ctxKey struct{}

// TLSConfig is the listener's TLS: 1.3 only, client certificates required and verified against the device CAs,
// then the device and serial checks of 3.2 in VerifyConnection.
func (s *Server) TLSConfig(cert tls.Certificate, deviceCAs *x509.CertPool) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    deviceCAs,
		NextProtos:   []string{"h2", "http/1.1"},
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("agentapi: no client certificate")
			}
			_, err := s.checkCert(context.Background(), cs.PeerCertificates[0])
			return err
		},
	}
}

// checkCert: SAN URI device ID, EKU clientAuth, device active, serial in device_certs for that device with state
// active or pending (D22); the per-request handler then activates a pending serial on first use. slice 7: the
// in-memory cache invalidated through the change log and the per-serial connection index (R131, R145).
func (s *Server) checkCert(ctx context.Context, c *x509.Certificate) (string, error) {
	id, err := ca.DeviceID(c)
	if err != nil {
		return "", err
	}
	var state, certState string
	err = s.DB.QueryRowContext(ctx, `SELECT d.state, c.state FROM devices d JOIN device_certs c ON c.device_id = d.device_id
		WHERE d.device_id = ? AND c.serial = ?`, id, ca.SerialHex(c)).Scan(&state, &certState)
	if errors.Is(err, sql.ErrNoRows) && s.Recovery.On(ctx) {
		// 11.4: a certificate issued after the backup point; the TLS layer verified its chain to the device CA.
		return s.recoveryCert(ctx, id, c)
	}
	if err != nil {
		return "", fmt.Errorf("agentapi: unknown device certificate: %w", errBlocked)
	}
	if state != "active" || (certState != "active" && certState != "pending") {
		return "", fmt.Errorf("agentapi: device %s or certificate not active: %w", state, errBlocked)
	}
	return id, nil
}

var errBlocked = errors.New(proto.ErrDeviceBlocked)

// Handler returns the /v1 routes behind the per-request device check (R131).
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/work", s.work)
	mux.HandleFunc("POST /v1/results", s.results)
	mux.HandleFunc("POST /v1/heartbeat", s.heartbeat)
	mux.HandleFunc("POST /v1/health", s.health)
	mux.HandleFunc("POST /v1/inventory", s.inventory)
	mux.HandleFunc("POST /v1/logs", s.logs)
	mux.HandleFunc("POST /v1/renew", s.renew)
	mux.HandleFunc("POST /v1/held-objects", s.heldObjects)
	if s.Artifacts != nil {
		mux.HandleFunc("GET /v1/artifacts/{sha256}", s.Artifacts.Serve)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			writeErr(w, http.StatusUnauthorized, "E_DEVICE", "client certificate required")
			return
		}
		c := r.TLS.PeerCertificates[0]
		id, err := s.checkCert(r.Context(), c)
		if err != nil {
			writeErr(w, http.StatusForbidden, proto.ErrDeviceBlocked, "device not active")
			return
		}
		// D22: the first request with a renewed (pending) certificate activates it and revokes the previous one.
		if _, err := enroll.FirstUse(r.Context(), s.DB, id, ca.SerialHex(c)); err != nil {
			s.Log.Printf("certificate first use: %v", err)
			writeErr(w, http.StatusServiceUnavailable, "E_UNAVAILABLE", "try again")
			return
		}
		if s.Recovery.On(r.Context()) && recoveryClosed[r.Method+" "+r.URL.Path] {
			// Common 10.4: these wait in the client's outbox until recovery ends.
			w.Header().Set("Retry-After", "300")
			writeErr(w, http.StatusServiceUnavailable, "E_RECOVERY", "server in recovery mode, retry later")
			return
		}
		mux.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, id)))
	})
}

func deviceOf(r *http.Request) string { return r.Context().Value(ctxKey{}).(string) }

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, proto.Error{Error: code, Message: msg})
}

// readBody reads a strictly parsed JSON body within 16 MiB decompressed; gzip bodies also within a 20:1 ratio
// (Common 13, LLD Server 5.6 limits.GzipReader).
func readBody(w http.ResponseWriter, r *http.Request, out any) bool {
	body := http.MaxBytesReader(w, r.Body, proto.MaxBody)
	var data []byte
	var err error
	if r.Header.Get("Content-Encoding") == "gzip" {
		cr := &countingReader{r: body}
		var zr *gzip.Reader
		if zr, err = gzip.NewReader(cr); err == nil {
			data, err = io.ReadAll(io.LimitReader(zr, proto.MaxBody+1))
		}
		if err == nil && (len(data) > proto.MaxBody || int64(len(data)) > 20*max(cr.n, 1)) {
			writeErr(w, http.StatusRequestEntityTooLarge, "E_TOO_LARGE", "decompressed body over the limit or ratio")
			return false
		}
	} else {
		data, err = io.ReadAll(body)
	}
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeErr(w, http.StatusRequestEntityTooLarge, "E_TOO_LARGE", "body over 16 MiB")
		} else {
			writeErr(w, http.StatusBadRequest, "E_SCHEMA", err.Error())
		}
		return false
	}
	if err := proto.Decode(data, out); err != nil {
		writeErr(w, http.StatusBadRequest, "E_SCHEMA", err.Error())
		return false
	}
	return true
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func (s *Server) results(w http.ResponseWriter, r *http.Request) {
	var req proto.ResultsRequest
	if !readBody(w, r, &req) {
		return
	}
	resp, err := s.Ingest.Results(r.Context(), deviceOf(r), req.Items)
	if err != nil {
		s.Log.Printf("results: %v", err)
		writeErr(w, http.StatusServiceUnavailable, "E_UNAVAILABLE", "try again")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) heartbeat(w http.ResponseWriter, r *http.Request) {
	var req proto.HeartbeatRequest
	if !readBody(w, r, &req) {
		return
	}
	err := s.Ingest.Heartbeat(r.Context(), deviceOf(r), &req, s.Now().Unix())
	var rej *ingest.RejectError
	switch {
	case errors.Is(err, ingest.ErrStaleStatus):
		writeErr(w, http.StatusConflict, "E_SEQUENCE", err.Error())
		return
	case errors.As(err, &rej):
		writeErr(w, http.StatusBadRequest, "E_SCHEMA", err.Error())
		return
	case err != nil:
		s.Log.Printf("heartbeat: %v", err)
		writeErr(w, http.StatusServiceUnavailable, "E_UNAVAILABLE", "try again")
		return
	}
	writeJSON(w, http.StatusOK, proto.HeartbeatResponse{ServerTime: s.Now().Unix(), MinProtocol: proto.MinProtocol, MaxProtocol: proto.MaxProtocol})
}

// renew is POST /v1/renew (5.2): a CSR with a new P-256 key over the current mTLS session; the certificate is
// pending until its first use (D22).
func (s *Server) renew(w http.ResponseWriter, r *http.Request) {
	if s.Enroll == nil || s.Enroll.CA == nil {
		writeErr(w, http.StatusServiceUnavailable, "E_UNAVAILABLE", "no device CA on this node")
		return
	}
	var req proto.RenewRequest
	if !readBody(w, r, &req) {
		return
	}
	resp, err := s.Enroll.Renew(r.Context(), deviceOf(r), req.CSRPEM)
	var se *enroll.SchemaError
	switch {
	case errors.As(err, &se):
		writeErr(w, http.StatusBadRequest, "E_SCHEMA", se.Error())
	case err != nil:
		s.Log.Printf("renew: %v", err)
		writeErr(w, http.StatusServiceUnavailable, "E_UNAVAILABLE", "try again")
	default:
		writeJSON(w, http.StatusOK, resp)
	}
}

// health is POST /v1/health (R164).
func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	var req proto.HealthRequest
	if !readBody(w, r, &req) {
		return
	}
	resp, err := s.Ingest.Health(r.Context(), deviceOf(r), req.Samples)
	if err != nil {
		s.Log.Printf("health: %v", err)
		writeErr(w, http.StatusServiceUnavailable, "E_UNAVAILABLE", "try again")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// logs is POST /v1/logs (Common 10.2): 200 {acked_seqs, rejected}.
func (s *Server) logs(w http.ResponseWriter, r *http.Request) {
	var req proto.LogsRequest
	if !readBody(w, r, &req) {
		return
	}
	resp, err := s.Ingest.Logs(r.Context(), deviceOf(r), req.Batches)
	if err != nil {
		s.Log.Printf("logs: %v", err)
		writeErr(w, http.StatusServiceUnavailable, "E_UNAVAILABLE", "try again")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// inventory is POST /v1/inventory (Common 10.1): 200 {acked_seq} or 409 {need_full: true}.
func (s *Server) inventory(w http.ResponseWriter, r *http.Request) {
	var env json.RawMessage
	if !readBody(w, r, &env) {
		return
	}
	seq, err := s.Ingest.Inventory(r.Context(), deviceOf(r), env)
	var rej *ingest.RejectError
	switch {
	case errors.Is(err, ingest.ErrNeedFull):
		writeJSON(w, http.StatusConflict, proto.InventoryResponse{NeedFull: true})
	case errors.As(err, &rej):
		writeErr(w, http.StatusBadRequest, "E_SCHEMA", err.Error())
	case err != nil:
		s.Log.Printf("inventory: %v", err)
		writeErr(w, http.StatusServiceUnavailable, "E_UNAVAILABLE", "try again")
	default:
		writeJSON(w, http.StatusOK, proto.InventoryResponse{AckedSeq: seq})
	}
}

// ParseWorkQuery reads the GET /v1/work query (Common 10.1).
func ParseWorkQuery(r *http.Request) (proto.WorkQuery, error) {
	q := r.URL.Query()
	var wq proto.WorkQuery
	num := func(name string, dst *int64) error {
		v := q.Get(name)
		if v == "" {
			return nil
		}
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			return fmt.Errorf("query %s", name)
		}
		*dst = n
		return nil
	}
	for name, dst := range map[string]*int64{"wait": &wq.Wait, "policy": &wq.Policy, "baseline": &wq.Baseline, "record": &wq.Record,
		"catalog": &wq.Catalog, "revocation": &wq.Revocation, "settings": &wq.Settings} {
		if err := num(name, dst); err != nil {
			return wq, err
		}
	}
	if wq.Wait > proto.MaxWait {
		wq.Wait = proto.MaxWait
	}
	if q.Has("catalog_pending") {
		var n int64
		if err := num("catalog_pending", &n); err != nil {
			return wq, err
		}
		wq.CatalogPending = &n
	}
	if a := q.Get("catalog_after"); a != "" {
		if _, err := ids.ParseDigest(a); err != nil {
			return wq, errors.New("query catalog_after")
		}
		wq.CatalogAfter = &a
	}
	return wq, nil
}

func (s *Server) work(w http.ResponseWriter, r *http.Request) {
	dev := deviceOf(r)
	wq, err := ParseWorkQuery(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "E_SCHEMA", err.Error())
		return
	}
	ctx := r.Context()
	if s.Recovery.On(ctx) {
		s.recoveryWork(w, r, dev, wq)
		return
	}
	// 5.5 step 2: takeover. The newest request owns the device's long poll; an older one answers 204.
	session := ids.NewUUIDv7()
	err = db.Tx(ctx, s.DB, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO longpoll_sessions (device_id, node_id, session_id, started_at) VALUES (?, ?, ?, NOW(6))
			ON DUPLICATE KEY UPDATE node_id = VALUES(node_id), session_id = VALUES(session_id), started_at = VALUES(started_at)`,
			dev, s.NodeID, session); err != nil {
			return err
		}
		return db.Change(ctx, tx, dev, "longpoll_replaced")
	})
	if err != nil {
		s.Log.Printf("work: %v", err)
		writeErr(w, http.StatusServiceUnavailable, "E_UNAVAILABLE", "try again")
		return
	}
	wake, cancel := s.Hub.Wait(dev)
	defer cancel()
	s.Hub.Wake(dev) // an older waiter on this node rechecks its session at once
	deadline := time.NewTimer(time.Duration(wq.Wait) * time.Second)
	defer deadline.Stop()
	for {
		resp, delivered, err := s.Compute(ctx, dev, wq)
		var cancelIDs []string
		if err == nil {
			resp.Cancels, cancelIDs, err = s.cancels(ctx, dev)
		}
		if err != nil {
			s.Log.Printf("work: %v", err)
			writeErr(w, http.StatusServiceUnavailable, "E_UNAVAILABLE", "try again")
			return
		}
		if len(resp.Objects) > 0 || len(resp.Jobs) > 0 || len(resp.Cancels) > 0 || len(resp.Artifacts) > 0 {
			now := s.Now().Unix()
			if err := db.Tx(ctx, s.DB, func(tx *sql.Tx) error {
				// N296: a job cancelled while this response was built isn't sent (the cancel and the delivery
				// serialize on the job row).
				ok, err := jobs.Deliverable(ctx, tx, delivered)
				if err != nil {
					return err
				}
				var keepJobs []proto.WorkJob
				var keepIDs []string
				for i, id := range delivered {
					if ok[id] {
						keepJobs, keepIDs = append(keepJobs, resp.Jobs[i]), append(keepIDs, id)
					}
				}
				if keepJobs == nil {
					keepJobs = []proto.WorkJob{}
				}
				resp.Jobs, delivered = keepJobs, keepIDs
				for _, a := range resp.Artifacts {
					if _, err := tx.ExecContext(ctx, "UPDATE jobs SET artifact_offered_at = ? WHERE job_id = ?", now, a.JobID); err != nil {
						return err
					}
				}
				for _, c := range cancelIDs {
					if _, err := tx.ExecContext(ctx, "UPDATE cancels SET last_sent_at = ? WHERE cancel_id = ?", now, c); err != nil {
						return err
					}
				}
				return jobs.MarkDelivered(ctx, tx, delivered, now)
			}); err != nil {
				s.Log.Printf("work: %v", err)
				writeErr(w, http.StatusServiceUnavailable, "E_UNAVAILABLE", "try again")
				return
			}
			writeJSON(w, http.StatusOK, resp)
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-deadline.C:
			w.WriteHeader(http.StatusNoContent)
			return
		case <-wake:
		}
		var cur string
		if err := s.DB.QueryRowContext(ctx, "SELECT session_id FROM longpoll_sessions WHERE device_id = ?", dev).Scan(&cur); err != nil || cur != session {
			w.WriteHeader(http.StatusNoContent) // replaced by a newer long poll
			return
		}
	}
}

// Compute is 5.5 step 3: the objects the device is missing, in Common 10.1 order, and its deliverable jobs.
func (s *Server) Compute(ctx context.Context, dev string, wq proto.WorkQuery) (*proto.WorkResponse, []string, error) {
	resp := &proto.WorkResponse{Objects: []json.RawMessage{}, Jobs: []proto.WorkJob{}, Cancels: []json.RawMessage{}, Artifacts: []proto.Artifact{}}
	budget := proto.MaxBody - (1 << 20) // stay within the body limit with room for the wrapper
	add := func(env []byte) bool {
		if len(env) > budget && len(resp.Objects) > 0 {
			return false
		}
		budget -= len(env)
		resp.Objects = append(resp.Objects, env)
		return true
	}
	// POLICY: every version above the held one, oldest first.
	rows, err := s.DB.QueryContext(ctx, "SELECT envelope FROM trust_objects WHERE type = 'POLICY' AND version > ? ORDER BY version", wq.Policy)
	if err != nil {
		return nil, nil, err
	}
	for rows.Next() {
		var env []byte
		if err := rows.Scan(&env); err != nil {
			rows.Close()
			return nil, nil, err
		}
		add(env)
	}
	rows.Close()
	// BASELINE: the current one if newer.
	if v, env, err := db.Latest(ctx, s.DB, "BASELINE"); err != nil {
		return nil, nil, err
	} else if v > wq.Baseline {
		add(env)
	}
	// DEVICE_RECORD: the device's newest if newer.
	var recEnv []byte
	err = s.DB.QueryRowContext(ctx, "SELECT envelope FROM device_records WHERE device_id = ? AND record_version > ? ORDER BY record_version DESC LIMIT 1",
		dev, wq.Record).Scan(&recEnv)
	if err == nil {
		add(recEnv)
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, nil, err
	}
	// CATALOG (D1, V1, R141): header first, then the items of its active set the held generation lacks, ascending
	// digest, resumable after catalog_after while that generation is pending.
	gen, header, err := db.Latest(ctx, s.DB, "CATALOG")
	if err != nil {
		return nil, nil, err
	}
	if gen > wq.Catalog {
		add(header)
		after := ""
		if wq.CatalogPending != nil && *wq.CatalogPending == gen && wq.CatalogAfter != nil {
			after = *wq.CatalogAfter
		}
		rows, err := s.DB.QueryContext(ctx, `SELECT i.envelope FROM catalog_active a JOIN catalog_items i ON i.digest = a.digest
			WHERE a.generation = ? AND a.digest > ? AND a.digest NOT IN (SELECT digest FROM catalog_active WHERE generation = ?)
			ORDER BY a.digest`, gen, after, wq.Catalog)
		if err != nil {
			return nil, nil, err
		}
		for rows.Next() {
			var env []byte
			if err := rows.Scan(&env); err != nil {
				rows.Close()
				return nil, nil, err
			}
			if !add(env) {
				break // the rest follows after the executor reports catalog_after
			}
		}
		rows.Close()
	}
	// REVOCATION (5.5, slice 8): the newest checkpoint set's parts from the one the device needs, then the ordinary
	// revocations above it (revocation.Delivery); what doesn't fit follows after the device reports its new held seq.
	revs, err := revstore.Delivery(ctx, s.DB, wq.Revocation, 0)
	if err != nil {
		return nil, nil, err
	}
	for _, env := range revs {
		if !add(env) {
			break
		}
	}
	// SETTINGS (slice 9a): the device's newest, after the catalog whose log_filters item it names.
	if v, env, _, err := settings.Latest(ctx, s.DB, dev); err != nil {
		return nil, nil, err
	} else if v > wq.Settings {
		add(env)
	}

	// Jobs: ready (or delivered and due for re-delivery), not held for another job (N222), inside the advance horizon,
	// window not over; max 100.
	d, err := db.GetDevice(ctx, s.DB, dev)
	if err != nil {
		return nil, nil, err
	}
	bl, err := db.CurrentBaseline(ctx, s.DB)
	if err != nil {
		return nil, nil, err
	}
	lim := baseline.Effective(bl, d.Classes)
	now := s.Now().Unix()
	jr, err := s.DB.QueryContext(ctx, `SELECT job_id, envelope, mode, digest, COALESCE(batch_id, ''), COALESCE(standing_id, '') FROM jobs WHERE device_id = ?
		AND (state = 'ready' OR (state = 'delivered' AND last_delivered_at <= ?)) AND held_for_job IS NULL
		AND not_before - ? <= ? AND ? <= not_after ORDER BY not_before, job_id LIMIT ?`,
		dev, now-int64(s.RedeliverAfter/time.Second), now, lim.MaxAdvanceS, now, proto.MaxJobsPerWork)
	if err != nil {
		return nil, nil, err
	}
	type row struct {
		id, mode, digest, batch, standing string
		env                               []byte
	}
	var jobRows []row
	for jr.Next() {
		var r row
		if err := jr.Scan(&r.id, &r.env, &r.mode, &r.digest, &r.batch, &r.standing); err != nil {
			jr.Close()
			return nil, nil, err
		}
		jobRows = append(jobRows, r)
	}
	jr.Close()
	if err := jr.Err(); err != nil {
		return nil, nil, err
	}
	var delivered []string
	for _, r := range jobRows {
		wj := proto.WorkJob{Job: r.env, Approvals: []json.RawMessage{}}
		size := len(r.env)
		if r.mode == "approval" {
			// The approvals of the job, or of its batch with the job's proof (Common 6.5, F1, 10.1).
			if wj.Approvals, wj.BatchProof, err = s.approvalsFor(ctx, r.id, r.digest, r.batch); err != nil {
				return nil, nil, err
			}
			for _, a := range wj.Approvals {
				size += len(a)
			}
		}
		if r.mode == "standing" {
			// The signed STANDING_APPROVAL travels with each of its jobs (Common 10.1). A standing approval revoked on
			// the server keeps its created jobs deliverable: devices refuse them once its REVOCATION arrives.
			if err := s.DB.QueryRowContext(ctx, "SELECT envelope FROM standing_approvals WHERE standing_id = ?", r.standing).Scan(&wj.Standing); err != nil {
				return nil, nil, fmt.Errorf("standing approval %s of job %s: %w", r.standing, r.id, err)
			}
			size += len(wj.Standing)
		}
		if size > budget {
			break
		}
		budget -= size
		resp.Jobs = append(resp.Jobs, wj)
		delivered = append(delivered, r.id)
	}
	if s.Artifacts != nil && d.OSFamily == "windows" {
		if resp.Artifacts, err = s.offers(ctx, dev, delivered, now); err != nil {
			return nil, nil, err
		}
	}
	return resp, delivered, nil
}

// cancels are the device's CANCEL envelopes with a job still cancel_pending (LLD Server 7.7, N296), each again after
// the re-delivery interval until the executor's RESULT ends the job (cancelled, or its own final state when it had
// started: R148).
func (s *Server) cancels(ctx context.Context, dev string) ([]json.RawMessage, []string, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT c.cancel_id, c.envelope FROM cancels c WHERE c.device_id = ?
		AND (c.last_sent_at IS NULL OR c.last_sent_at <= ?)
		AND EXISTS (SELECT 1 FROM jobs j WHERE j.cancel_id = c.cancel_id AND j.state = 'cancel_pending') ORDER BY c.created_at LIMIT 100`,
		dev, s.Now().Unix()-int64(s.RedeliverAfter/time.Second))
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	envs, idsOut := []json.RawMessage{}, []string{}
	for rows.Next() {
		var id string
		var env []byte
		if err := rows.Scan(&id, &env); err != nil {
			return nil, nil, err
		}
		envs, idsOut = append(envs, env), append(idsOut, id)
	}
	return envs, idsOut, rows.Err()
}

// offers are the artifact downloads a Windows agent is asked to make (LLD Client 4.4 step 1): for each of the
// device's jobs of an artifact task that is being delivered now, or is delivered or queued and wasn't offered in the
// last 10 minutes, the content URL of its manifest (artifact.ContentURL). The executor authorizes the URL again
// before the agent fetches anything (R40).
func (s *Server) offers(ctx context.Context, dev string, delivering []string, now int64) ([]proto.Artifact, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT j.job_id, j.state, i.envelope FROM jobs j JOIN catalog_items i ON i.digest = j.task_digest
		WHERE j.device_id = ? AND (j.state IN ('delivered', 'queued') AND (j.artifact_offered_at IS NULL OR j.artifact_offered_at <= ?)
		OR j.state = 'ready') ORDER BY j.job_id LIMIT 100`, dev, now-600)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []proto.Artifact{}
	for rows.Next() {
		var id, state string
		var env []byte
		if err := rows.Scan(&id, &state, &env); err != nil {
			return nil, err
		}
		if state == "ready" && !slices.Contains(delivering, id) {
			continue
		}
		var t payload.Task
		if db.PayloadOf(env, &t) != nil || t.Network != "artifact" {
			continue
		}
		u, err := artifact.ContentURL(t.Artifact)
		if err != nil {
			continue
		}
		out = append(out, proto.Artifact{JobID: id, URL: u})
	}
	return out, rows.Err()
}

// approvalsFor returns the stored approvals of a job (subject = its digest) or of its batch (subject = the batch
// root), with the batch proof.
func (s *Server) approvalsFor(ctx context.Context, jobID, digest, batchID string) ([]json.RawMessage, *proto.BatchProof, error) {
	subject := digest
	var proof *proto.BatchProof
	if batchID != "" {
		var root string
		var pj []byte
		if err := s.DB.QueryRowContext(ctx, `SELECT b.root, p.proof FROM batches b JOIN batch_proofs p ON p.batch_id = b.batch_id
			WHERE p.job_id = ?`, jobID).Scan(&root, &pj); err != nil {
			return nil, nil, err
		}
		proof = new(proto.BatchProof)
		if err := json.Unmarshal(pj, proof); err != nil {
			return nil, nil, err
		}
		subject = root
	}
	rows, err := s.DB.QueryContext(ctx, "SELECT envelope FROM approvals WHERE subject = ? ORDER BY created_at, approval_id", subject)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	out := []json.RawMessage{}
	for rows.Next() {
		var e []byte
		if err := rows.Scan(&e); err != nil {
			return nil, nil, err
		}
		out = append(out, e)
	}
	return out, proof, rows.Err()
}
