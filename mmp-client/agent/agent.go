// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package agent is mmp-agent (LLD Client 4): a courier that decides nothing. Its goroutines long-poll GET /v1/work
// and hand every object and job to the executor unchanged, upload the executor's outbox and acknowledge exactly what
// the server stored (D23), and send heartbeats with a fresh STATUS. Slice 1 uploads RESULTs, slice 4 also HEALTH and
// INVENTORY, slice 5 enrolls (enroll.go) and renews the certificate (renew.go). Logs are slice 6, artifacts the
// Windows slices, recovery mode slice 7.
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"mmp/common/version"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"mmp/client/agent/tlsid"
	"mmp/client/fetch"
	"mmp/client/trust"
	"mmp/common/canon"
	"mmp/common/envelope"
	"mmp/common/ipc"
	"mmp/common/payload"
	"mmp/common/proto"
)

// Version is the agent version sent in heartbeats.
var Version = version.Product // the product version (N300, -ldflags -X mmp/common/version.Product)

// Agent is a running agent.
type Agent struct {
	Trust *trust.File
	ID    *tlsid.Identity
	IPC   *IPC
	Log   *log.Logger
	// Intervals; zero means the LLD defaults (heartbeat 60 s ± 10 s, outbox idle 5 s).
	HeartbeatEvery time.Duration
	OutboxIdle     time.Duration
	// Dir is the identity directory; renewal (LLD Client 3, D22) writes tls.next.* there. Empty: no renewal.
	Dir string
	// RenewAfter is the certificate age that triggers renewal (default 20 days); RenewCheck how often it is checked
	// (default 1 h).
	RenewAfter, RenewCheck time.Duration

	mu       sync.Mutex
	client   *http.Client
	caKey    string
	lastRTT  int64
	idGen    int // raised when the identity changes (renewal)
	fetching map[string]bool
}

// Run starts the loops and returns when ctx ends.
func (a *Agent) Run(ctx context.Context) {
	var wg sync.WaitGroup
	loops := []func(context.Context){a.workLoop, a.outboxLoop, a.heartbeatLoop}
	if a.Dir != "" {
		loops = append(loops, a.renewLoop)
	}
	for _, f := range loops {
		wg.Add(1)
		go func(f func(context.Context)) { defer wg.Done(); f(ctx) }(f)
	}
	wg.Wait()
}

// httpClient returns the shared HTTP/2 client for the CA set in force (installer pin, or the policy's CAs once a
// POLICY is held). No proxy from the environment is ever used.
func (a *Agent) httpClient(cas []payload.TLSCA) (*http.Client, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	key, _ := json.Marshal(map[string]any{"cas": cas, "serial": a.ID.Serial()})
	if a.client != nil && a.caKey == string(key) {
		return a.client, nil
	}
	cfg, err := tlsid.Config(a.ID, a.Trust, cas)
	if err != nil {
		return nil, err
	}
	if a.client != nil {
		a.client.CloseIdleConnections()
	}
	a.client = &http.Client{Transport: &http.Transport{TLSClientConfig: cfg, ForceAttemptHTTP2: true, Proxy: nil,
		MaxIdleConnsPerHost: 4, IdleConnTimeout: 5 * time.Minute}}
	a.caKey = string(key)
	return a.client, nil
}

func (a *Agent) currentClient() (*http.Client, error) {
	var v ipc.VersionsResp
	if err := a.IPC.Call(ipc.OpVersions, map[string]any{}, &v); err != nil {
		return nil, err
	}
	return a.httpClient(v.ServerTLSCAs)
}

func (a *Agent) url(path string) string {
	u := a.Trust.AgentURL
	if u[len(u)-1] != '/' {
		u += "/"
	}
	return u + path
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// backoff is exponential 1 s → 5 min with full jitter (4.3).
type backoff struct{ n int }

func (b *backoff) next() time.Duration {
	d := time.Second << min(b.n, 9)
	if d > 5*time.Minute {
		d = 5 * time.Minute
	}
	b.n++
	return time.Duration(rand.Int64N(int64(d)) + 1)
}

func (b *backoff) reset() { b.n = 0 }

const blockedRetry = 15 * time.Minute

func blocked(resp *http.Response, body []byte) bool {
	if resp.StatusCode != http.StatusForbidden {
		return false
	}
	var e proto.Error
	json.Unmarshal(body, &e)
	return e.Error == proto.ErrDeviceBlocked
}

// blockedWait is the 15-minute wait after 403 E_DEVICE_BLOCKED (4.2), skipped when the identity changed since the
// request started: then the 403 was the renewed-away certificate (D22), not a blocked device.
func (a *Agent) blockedWait(ctx context.Context, gen int) {
	if a.gen() != gen {
		return
	}
	a.Log.Printf("device blocked; retrying every 15 min, never re-enrolling on its own")
	sleep(ctx, blockedRetry)
}

func (a *Agent) gen() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.idGen
}

func (a *Agent) workLoop(ctx context.Context) {
	var bo backoff
	for ctx.Err() == nil {
		gen := a.gen()
		var v ipc.VersionsResp
		if err := a.IPC.Call(ipc.OpVersions, map[string]any{}, &v); err != nil {
			a.Log.Printf("work: executor: %v", err)
			sleep(ctx, 5*time.Second)
			continue
		}
		client, err := a.httpClient(v.ServerTLSCAs)
		if err != nil {
			a.Log.Printf("work: %v", err)
			sleep(ctx, time.Minute)
			continue
		}
		q := url.Values{"wait": {strconv.Itoa(proto.MaxWait)}}
		for k, n := range map[string]int64{"policy": v.Policy, "baseline": v.Baseline, "record": v.Record, "catalog": v.Catalog,
			"revocation": v.Revocation, "settings": v.Settings} {
			q.Set(k, strconv.FormatInt(n, 10))
		}
		if v.CatalogPending != nil { // sent only when not null (R166)
			q.Set("catalog_pending", strconv.FormatInt(*v.CatalogPending, 10))
		}
		if v.CatalogAfter != nil {
			q.Set("catalog_after", *v.CatalogAfter)
		}
		rctx, cancel := context.WithTimeout(ctx, time.Duration(proto.MaxWait+15)*time.Second)
		req, _ := http.NewRequestWithContext(rctx, http.MethodGet, a.url("work?"+q.Encode()), nil)
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			if ctx.Err() == nil {
				a.Log.Printf("work: %v", err)
				sleep(ctx, bo.next())
			}
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, proto.MaxBody+1))
		resp.Body.Close()
		cancel()
		switch {
		case err != nil:
			sleep(ctx, bo.next())
		case resp.StatusCode == http.StatusNoContent:
			bo.reset()
			sleep(ctx, time.Duration(rand.Int64N(int64(2*time.Second))))
		case blocked(resp, body) && a.gen() != gen:
			// The certificate was renewed during the long poll and the old one revoked (D22): ask again at once.
		case blocked(resp, body):
			a.Log.Printf("work: device blocked; retrying every 15 min, never re-enrolling on its own")
			sleep(ctx, blockedRetry)
		case resp.StatusCode == http.StatusOK:
			bo.reset()
			var wr proto.WorkResponse
			if err := proto.Decode(body, &wr); err != nil {
				a.Log.Printf("work: bad response: %v", err)
				sleep(ctx, bo.next())
				continue
			}
			if wr.SendHeldObjects {
				// Common 10.4: a recovery-only response; anything else in it is a protocol error.
				if len(wr.Objects)+len(wr.Jobs)+len(wr.Cancels)+len(wr.Artifacts) > 0 {
					a.Log.Printf("work: protocol error: a send_held_objects response carries work; ignored")
				} else if err := a.uploadHeld(ctx); err != nil {
					a.Log.Printf("held objects: %v", err)
				}
				sleep(ctx, bo.next())
				continue
			}
			if !a.deliver(&wr) {
				// Every object refused and nothing else to do (e.g. a revocation fork, HLD R183): the server
				// would send the same again at once, so wait instead of looping.
				sleep(ctx, bo.next())
			}
		default:
			a.Log.Printf("work: HTTP %d: %s", resp.StatusCode, bytes.TrimSpace(body))
			sleep(ctx, bo.next())
		}
	}
}

// deliver hands everything to the executor unchanged, in order (4.1, 4.2). The IPC answers are logged only; the
// server learns outcomes from signed RESULTs.
// It reports progress: false when the response held only objects and the executor refused all of them.
func (a *Agent) deliver(wr *proto.WorkResponse) bool {
	installed := 0
	for _, obj := range wr.Objects {
		var r ipc.InstallObjectResp
		if err := a.IPC.Call(ipc.OpInstallObject, ipc.InstallObjectReq{Envelope: obj}, &r); err != nil {
			a.Log.Printf("install_object: %v", err)
		} else if !r.Installed {
			a.Log.Printf("install_object refused: %s", r.Refusal)
		} else {
			installed++
		}
	}
	for _, j := range wr.Jobs {
		var r ipc.SubmitJobResp
		if err := a.IPC.Call(ipc.OpSubmitJob, ipc.SubmitJobReq{Job: j.Job, Approvals: j.Approvals, BatchProof: batchProof(j.BatchProof), Standing: j.Standing}, &r); err != nil {
			a.Log.Printf("submit_job: %v", err)
		} else {
			a.Log.Printf("submit_job: state %s %s", r.State, r.Refusal)
		}
	}
	for _, c := range wr.Cancels {
		// Common 5.12: the executor cancels what hasn't started and signs a RESULT cancelled for each; the rest is
		// only logged (R148), the server learns from the job's own final RESULT.
		var r ipc.CancelJobResp
		if err := a.IPC.Call(ipc.OpCancelJob, ipc.CancelJobReq{Envelope: c}, &r); err != nil {
			a.Log.Printf("cancel_job: %v", err)
		} else {
			a.Log.Printf("cancel_job: cancelled %v, not cancelled %v", r.Cancelled, r.NotCancelled)
		}
	}
	for _, art := range wr.Artifacts {
		a.artifact(art)
	}
	return installed > 0 || len(wr.Objects) == 0 || len(wr.Jobs) > 0 || len(wr.Cancels) > 0 || len(wr.Artifacts) > 0
}

// artifact is one download for the executor (LLD Client 4.4): authorize_artifact first (nothing is fetched without
// it, D20, R40), then exactly the returned URL into artifacts\<job_id>.bin with the redirect, size and time limits,
// provide_artifact, and the file is deleted after the answer. One at a time, in the background.
func (a *Agent) artifact(art proto.Artifact) {
	a.mu.Lock()
	if a.fetching == nil {
		a.fetching = map[string]bool{}
	}
	if a.fetching[art.JobID] || a.Dir == "" {
		a.mu.Unlock()
		return
	}
	a.fetching[art.JobID] = true
	a.mu.Unlock()
	go func() {
		defer func() { a.mu.Lock(); delete(a.fetching, art.JobID); a.mu.Unlock() }()
		var auth ipc.AuthorizeArtifactResp
		if err := a.IPC.Call(ipc.OpAuthorizeArtifact, ipc.AuthorizeArtifactReq{JobID: art.JobID, URL: art.URL}, &auth); err != nil {
			a.Log.Printf("authorize_artifact %s: %v (nothing downloaded)", art.JobID, err)
			return
		}
		dir := filepath.Join(a.Dir, "artifacts")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			a.Log.Printf("artifact %s: %v", art.JobID, err)
			return
		}
		path := filepath.Join(dir, art.JobID+".bin")
		defer os.Remove(path)
		ctx, cancel := context.WithDeadline(context.Background(), time.Unix(auth.ExpiresAt, 0))
		defer cancel()
		if err := fetch.Get(ctx, auth.URL, path, "", a.Trust, auth.AllowedOrigins, auth.MaxBytes); err != nil {
			a.Log.Printf("artifact %s: %v", art.JobID, err)
			return
		}
		var r ipc.ProvideArtifactResp
		if err := a.IPC.Call(ipc.OpProvideArtifact, ipc.ProvideArtifactReq{JobID: art.JobID, Path: path}, &r); err != nil {
			a.Log.Printf("provide_artifact %s: %v", art.JobID, err)
		} else if !r.Accepted {
			a.Log.Printf("provide_artifact %s refused: %s", art.JobID, r.Refusal)
		} else {
			a.Log.Printf("artifact %s handed over", art.JobID)
		}
	}()
}

// resultRef reads (job_id, run_id, state) from a RESULT envelope to match the server's acks (4.2, D23).
func resultRef(env []byte) (proto.ResultAck, string, bool) {
	var e envelope.Envelope
	if canon.Decode(env, &e) != nil {
		return proto.ResultAck{}, "", false
	}
	p, err := envelope.B64.DecodeString(e.Payload)
	if err != nil {
		return proto.ResultAck{}, e.Type, false
	}
	var r struct {
		JobID string `json:"job_id"`
		RunID string `json:"run_id"`
		State string `json:"state"`
	}
	if json.Unmarshal(p, &r) != nil {
		return proto.ResultAck{}, e.Type, false
	}
	return proto.ResultAck{JobID: r.JobID, RunID: r.RunID, State: r.State}, e.Type, true
}

func (a *Agent) post(ctx context.Context, path string, body any) (*http.Response, []byte, error) {
	client, err := a.currentClient()
	if err != nil {
		return nil, nil, err
	}
	b, err := json.Marshal(body)
	if err != nil {
		return nil, nil, err
	}
	rctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(rctx, http.MethodPost, a.url(path), bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	rb, err := io.ReadAll(io.LimitReader(resp.Body, proto.MaxBody+1))
	return resp, rb, err
}

func (a *Agent) outboxLoop(ctx context.Context) {
	idle := a.OutboxIdle
	if idle == 0 {
		idle = 5 * time.Second
	}
	var bo backoff
	for ctx.Err() == nil {
		var got ipc.GetOutboxResp
		if err := a.IPC.Call(ipc.OpGetOutbox, ipc.GetOutboxReq{SinceSeq: 0, MaxItems: 300, MaxBytes: 8 << 20}, &got); err != nil {
			a.Log.Printf("outbox: executor: %v", err)
			sleep(ctx, 5*time.Second)
			continue
		}
		byType := map[string][]ipc.OutboxItem{}
		for _, it := range got.Items {
			_, typ, _ := resultRef(it.Envelope)
			byType[typ] = append(byType[typ], it)
		}
		if len(byType["RESULT"])+len(byType["HEALTH"])+len(byType["INVENTORY"])+len(byType["LOGBATCH"]) == 0 {
			sleep(ctx, idle)
			continue
		}
		var err error
		if items := byType["RESULT"]; len(items) > 0 {
			err = a.uploadResults(ctx, items)
		}
		if items := byType["HEALTH"]; len(items) > 0 && err == nil {
			err = a.uploadHealth(ctx, items)
		}
		for _, it := range byType["INVENTORY"] {
			if err == nil {
				err = a.uploadInventory(ctx, it)
			}
		}
		if items := byType["LOGBATCH"]; len(items) > 0 && err == nil {
			err = a.uploadLogs(ctx, items)
		}
		if err != nil {
			a.Log.Printf("outbox: %v", err)
			sleep(ctx, bo.next())
			continue
		}
		bo.reset()
	}
}

// uploadResults posts RESULTs and acknowledges exactly the stored ones; rejected items are reported with
// reject_outbox. A batch refused as a whole (400/413) is retried item by item to find the bad one (4.3).
func (a *Agent) uploadResults(ctx context.Context, items []ipc.OutboxItem) error {
	gen := a.gen()
	envs := make([]json.RawMessage, len(items))
	for i, it := range items {
		envs[i] = it.Envelope
	}
	resp, body, err := a.post(ctx, "results", proto.ResultsRequest{Items: envs})
	if err != nil {
		return err
	}
	switch {
	case resp.StatusCode == http.StatusOK:
	case (resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusRequestEntityTooLarge) && len(items) > 1:
		for _, it := range items {
			if err := a.uploadResults(ctx, []ipc.OutboxItem{it}); err != nil {
				return err
			}
		}
		return nil
	case resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusRequestEntityTooLarge:
		return a.IPC.Call(ipc.OpRejectOutbox, ipc.RejectOutboxReq{IDs: []int64{items[0].OutboxSeq}, Error: fmt.Sprintf("HTTP %d", resp.StatusCode)}, nil)
	case blocked(resp, body):
		a.blockedWait(ctx, gen)
		return nil
	default:
		return fmt.Errorf("results: HTTP %d", resp.StatusCode)
	}
	var rr proto.ResultsResponse
	if err := proto.Decode(body, &rr); err != nil {
		return err
	}
	acked := map[proto.ResultAck]bool{}
	for _, k := range rr.Acked {
		acked[k] = true
	}
	var ack, rej []int64
	for i, it := range items {
		ref, _, ok := resultRef(it.Envelope)
		if ok && acked[ref] {
			ack = append(ack, it.OutboxSeq)
		}
		for _, r := range rr.Rejected {
			if r.Index == i {
				rej = append(rej, it.OutboxSeq)
			}
		}
	}
	if len(ack) > 0 {
		if err := a.IPC.Call(ipc.OpAckOutbox, ipc.AckOutboxReq{IDs: ack}, nil); err != nil {
			return err
		}
	}
	if len(rej) > 0 {
		if err := a.IPC.Call(ipc.OpRejectOutbox, ipc.RejectOutboxReq{IDs: rej, Error: "rejected by the server"}, nil); err != nil {
			return err
		}
	}
	if len(ack) == 0 && len(rej) == 0 {
		return errors.New("results: nothing acknowledged")
	}
	return nil
}

// seqOf reads the seq of a HEALTH or INVENTORY envelope.
func seqOf(env []byte) (int64, bool) {
	var e envelope.Envelope
	if canon.Decode(env, &e) != nil {
		return 0, false
	}
	p, err := envelope.B64.DecodeString(e.Payload)
	if err != nil {
		return 0, false
	}
	var v struct {
		Seq int64 `json:"seq"`
	}
	if json.Unmarshal(p, &v) != nil {
		return 0, false
	}
	return v.Seq, true
}

// uploadHealth posts HEALTH samples (R164) and acknowledges exactly the acked seqs; rejected ones are reported.
func (a *Agent) uploadHealth(ctx context.Context, items []ipc.OutboxItem) error {
	gen := a.gen()
	envs := make([]json.RawMessage, len(items))
	for i, it := range items {
		envs[i] = it.Envelope
	}
	resp, body, err := a.post(ctx, "health", proto.HealthRequest{Samples: envs})
	if err != nil {
		return err
	}
	switch {
	case resp.StatusCode == http.StatusOK:
	case blocked(resp, body):
		a.blockedWait(ctx, gen)
		return nil
	case resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusRequestEntityTooLarge:
		ids := []int64{}
		for _, it := range items {
			ids = append(ids, it.OutboxSeq)
		}
		return a.IPC.Call(ipc.OpRejectOutbox, ipc.RejectOutboxReq{IDs: ids, Error: fmt.Sprintf("HTTP %d", resp.StatusCode)}, nil)
	default:
		return fmt.Errorf("health: HTTP %d", resp.StatusCode)
	}
	var hr proto.HealthResponse
	if err := proto.Decode(body, &hr); err != nil {
		return err
	}
	acked, rejected := map[int64]bool{}, map[int64]bool{}
	for _, q := range hr.AckedSeqs {
		acked[q] = true
	}
	for _, r := range hr.Rejected {
		rejected[r.Seq] = true
	}
	var ack, rej []int64
	for _, it := range items {
		q, _ := seqOf(it.Envelope)
		switch {
		case acked[q]:
			ack = append(ack, it.OutboxSeq)
		case rejected[q]:
			rej = append(rej, it.OutboxSeq)
		}
	}
	if len(ack) > 0 {
		if err := a.IPC.Call(ipc.OpAckOutbox, ipc.AckOutboxReq{IDs: ack}, nil); err != nil {
			return err
		}
	}
	if len(rej) > 0 {
		return a.IPC.Call(ipc.OpRejectOutbox, ipc.RejectOutboxReq{IDs: rej, Error: "rejected by the server"}, nil)
	}
	return nil
}

// uploadHeld answers send_held_objects (Common 10.4, D29, R146, R175): the executor's held-object set page by page
// (get_held_objects, 8 MiB), each page uploaded unchanged with POST /v1/held-objects before the next is asked for.
func (a *Agent) uploadHeld(ctx context.Context) error {
	cursor, pages, objects := "", 0, 0
	for ctx.Err() == nil {
		var page ipc.GetHeldObjectsResp
		if err := a.IPC.Call(ipc.OpGetHeldObjects, ipc.GetHeldObjectsReq{Cursor: cursor, MaxBytes: 8 << 20}, &page); err != nil {
			return fmt.Errorf("get_held_objects: %w", err)
		}
		if len(page.Objects) > 0 {
			resp, body, err := a.post(ctx, "held-objects", proto.HeldObjectsRequest{Objects: page.Objects})
			if err != nil {
				return err
			}
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("held-objects: HTTP %d: %s", resp.StatusCode, bytes.TrimSpace(body))
			}
			pages++
			objects += len(page.Objects)
		}
		if page.NextCursor == "" {
			break
		}
		cursor = page.NextCursor
	}
	a.Log.Printf("held objects: %d uploaded in %d page(s) (server recovery)", objects, pages)
	return nil
}

// uploadLogs posts LOGBATCHes (Common 10.2) and acknowledges exactly the acked seqs: stored, duplicates and batches at
// or below the server's log_retired_seq (R147). Rejected ones are reported with reject_outbox. 503 (recovery mode,
// Common 10.4): they stay in the outbox.
func (a *Agent) uploadLogs(ctx context.Context, items []ipc.OutboxItem) error {
	gen := a.gen()
	envs := make([]json.RawMessage, len(items))
	for i, it := range items {
		envs[i] = it.Envelope
	}
	resp, body, err := a.post(ctx, "logs", proto.LogsRequest{Batches: envs})
	if err != nil {
		return err
	}
	switch {
	case resp.StatusCode == http.StatusOK:
	case blocked(resp, body):
		a.blockedWait(ctx, gen)
		return nil
	case (resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusRequestEntityTooLarge) && len(items) > 1:
		for _, it := range items {
			if err := a.uploadLogs(ctx, []ipc.OutboxItem{it}); err != nil {
				return err
			}
		}
		return nil
	case resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusRequestEntityTooLarge:
		return a.IPC.Call(ipc.OpRejectOutbox, ipc.RejectOutboxReq{IDs: []int64{items[0].OutboxSeq}, Error: fmt.Sprintf("HTTP %d", resp.StatusCode)}, nil)
	default:
		return fmt.Errorf("logs: HTTP %d", resp.StatusCode)
	}
	var lr proto.LogsResponse
	if err := proto.Decode(body, &lr); err != nil {
		return err
	}
	acked, rejected := map[int64]bool{}, map[int64]bool{}
	for _, q := range lr.AckedSeqs {
		acked[q] = true
	}
	for _, r := range lr.Rejected {
		rejected[r.Seq] = true
	}
	var ack, rej []int64
	for _, it := range items {
		q, _ := seqOf(it.Envelope)
		switch {
		case acked[q]:
			ack = append(ack, it.OutboxSeq)
		case rejected[q]:
			rej = append(rej, it.OutboxSeq)
		}
	}
	if len(ack) > 0 {
		if err := a.IPC.Call(ipc.OpAckOutbox, ipc.AckOutboxReq{IDs: ack}, nil); err != nil {
			return err
		}
	}
	if len(rej) > 0 {
		return a.IPC.Call(ipc.OpRejectOutbox, ipc.RejectOutboxReq{IDs: rej, Error: "rejected by the server"}, nil)
	}
	return nil
}

// uploadInventory posts one INVENTORY (Common 10.1). The slice-4 collector sends full snapshots only, so a 409
// need_full means the server already holds a newer one: the item is dropped (request_full_inventory comes with the
// deltas, slice 6).
func (a *Agent) uploadInventory(ctx context.Context, it ipc.OutboxItem) error {
	gen := a.gen()
	resp, body, err := a.post(ctx, "inventory", json.RawMessage(it.Envelope))
	if err != nil {
		return err
	}
	switch {
	case resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusConflict:
		if resp.StatusCode == http.StatusConflict {
			a.Log.Printf("inventory: server answered need_full; dropping outbox item %d", it.OutboxSeq)
		}
		return a.IPC.Call(ipc.OpAckOutbox, ipc.AckOutboxReq{IDs: []int64{it.OutboxSeq}}, nil)
	case blocked(resp, body):
		a.blockedWait(ctx, gen)
		return nil
	case resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusRequestEntityTooLarge:
		return a.IPC.Call(ipc.OpRejectOutbox, ipc.RejectOutboxReq{IDs: []int64{it.OutboxSeq}, Error: fmt.Sprintf("HTTP %d", resp.StatusCode)}, nil)
	}
	return fmt.Errorf("inventory: HTTP %d", resp.StatusCode)
}

func (a *Agent) heartbeatLoop(ctx context.Context) {
	every := a.HeartbeatEvery
	for ctx.Err() == nil {
		a.heartbeat(ctx)
		d := every
		if d == 0 {
			d = 50*time.Second + time.Duration(rand.Int64N(int64(20*time.Second)))
		}
		sleep(ctx, d)
	}
}

// heartbeat sends one heartbeat with a STATUS fetched right before (Common 9.1); without the executor the status is
// omitted (4.3).
func (a *Agent) heartbeat(ctx context.Context) {
	var status json.RawMessage
	a.mu.Lock()
	spki := a.ID.SPKI()
	a.mu.Unlock()
	// N149: the current TLS public key, so the executor signs key_storage from its own record of the keys it made.
	if err := a.IPC.Call(ipc.OpStatus, ipc.StatusReq{AgentKey: spki}, &status); err != nil {
		status = nil
	}
	start := time.Now()
	resp, body, err := a.post(ctx, "heartbeat", proto.HeartbeatRequest{AgentVersion: Version, Protocol: proto.Protocol,
		AgentTime: time.Now().Unix(), LastRTTMs: a.lastRTT, Status: status})
	if err != nil {
		a.Log.Printf("heartbeat: %v", err)
		return
	}
	a.lastRTT = time.Since(start).Milliseconds()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusConflict {
		a.Log.Printf("heartbeat: HTTP %d: %s", resp.StatusCode, bytes.TrimSpace(body))
	}
}

// batchProof passes the unsigned batch proof (Common 6.5, F1) through to the executor as JSON.
func batchProof(p *proto.BatchProof) json.RawMessage {
	if p == nil {
		return nil
	}
	b, _ := json.Marshal(p)
	return b
}
