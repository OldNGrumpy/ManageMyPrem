// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package agent

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"encoding/json"
	"mmp/client/agent/tlsid"
	"mmp/common/ipc"
	"mmp/common/proto"
)

// Renewal defaults (LLD Client 3; Common/HLD 3.4.1).
const (
	DefaultRenewAfter = 20 * 24 * time.Hour
	defaultRenewCheck = time.Hour
)

// RenewNowFile in the identity directory asks for a renewal at the next check (N173).
const RenewNowFile = "renew-now"

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

func (a *Agent) renewLoop(ctx context.Context) {
	after, every := a.RenewAfter, a.RenewCheck
	if after == 0 {
		after = DefaultRenewAfter
	}
	if every == 0 {
		every = defaultRenewCheck
	}
	for ctx.Err() == nil {
		a.mu.Lock()
		leaf := a.ID.Leaf()
		a.mu.Unlock()
		// An administrator can ask for a renewal now with a file renew-now in the identity directory (and a restart
		// of the agent, which checks at once): e.g. to move a Windows agent's key file into CNG (N173).
		now := a.Dir != "" && fileExists(filepath.Join(a.Dir, RenewNowFile))
		if leaf != nil && (now || time.Since(leaf.NotBefore) >= after) {
			if err := a.renew(ctx); err != nil {
				a.Log.Printf("renew: %v (keeping the current certificate; trying again later)", err)
			} else if now {
				os.Remove(filepath.Join(a.Dir, RenewNowFile))
			}
		}
		sleep(ctx, every)
	}
}

// renew is LLD Client 3's renewal (D5, D22): a new P-256 key and CSR over the current mTLS session; the answer goes
// to tls.next.key/crt; the agent switches to it and, after one successful request with it, renames it over tls.key/
// crt. If that request fails, it goes back to the old pair (still active on the server) and renews again later.
func (a *Agent) renew(ctx context.Context) error {
	// N173: on Windows a CNG key, also for an agent that had a key file. N358: if the executor doesn't answer, no
	// renewal now: the current certificate stays, renew-now stays, and the next check tries again.
	key, err := newTLSKey(a.keyIPC(), a.Log)
	if err != nil {
		return err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "mmp-agent " + a.ID.DeviceID}}, key.signer)
	if err != nil {
		key.discard(a.keyIPC())
		return err
	}
	resp, body, err := a.post(ctx, "renew", proto.RenewRequest{CSRPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))})
	if err != nil {
		key.discard(a.keyIPC())
		return err
	}
	if resp.StatusCode != http.StatusOK {
		key.discard(a.keyIPC())
		return fmt.Errorf("HTTP %d %s", resp.StatusCode, body)
	}
	var rr proto.RenewResponse
	if err := proto.Decode(body, &rr); err != nil {
		key.discard(a.keyIPC())
		return err
	}
	next := func(n string) string { return filepath.Join(a.Dir, n) }
	if err := key.save(a.Dir, "tls.next"); err != nil {
		return err
	}
	if err := os.WriteFile(next("tls.next.crt"), []byte(rr.CertPEM), 0o644); err != nil {
		return err
	}
	nid, err := tlsid.LoadFiles(a.Dir, "tls.next.crt", "tls.next.key")
	if err != nil {
		return err
	}
	old := a.switchID(nid)
	// One successful request with the new pair activates it on the server (D22).
	if err := a.probe(ctx); err != nil {
		a.switchID(old)
		return fmt.Errorf("new certificate %s not accepted: %w", nid.Serial(), err)
	}
	if err := promoteKey(a.Dir, "tls.next", "tls"); err != nil {
		return err
	}
	if err := os.Rename(next("tls.next.crt"), next("tls.crt")); err != nil {
		return err
	}
	a.Log.Printf("renew: certificate %s in use (was %s)", nid.Serial(), old.Serial())
	// The replaced CNG key goes, once the executor knows the new one is current (it refuses to delete that one).
	if old.KeyRef != nil && a.IPC != nil {
		var st json.RawMessage
		a.IPC.Call(ipc.OpStatus, ipc.StatusReq{AgentKey: nid.SPKI()}, &st)
		if err := a.IPC.Call(ipc.OpAgentKeyDelete, ipc.AgentKeyDeleteReq{Name: old.KeyRef.Name}, nil); err != nil {
			a.Log.Printf("renew: old CNG key %s not deleted: %v", old.KeyRef.Name, err)
		}
	}
	return nil
}

// keyIPC is the executor IPC for agent keys; nil when the agent has none (tests).
func (a *Agent) keyIPC() keyCaller {
	if a.IPC == nil {
		return nil
	}
	return a.IPC
}

func (a *Agent) switchID(id *tlsid.Identity) *tlsid.Identity {
	a.mu.Lock()
	defer a.mu.Unlock()
	old := a.ID
	a.ID = id
	a.idGen++
	if a.client != nil {
		a.client.CloseIdleConnections()
	}
	a.client = nil
	return old
}

// probe sends one heartbeat with the current identity and requires 200 (409 also proves the TLS session).
func (a *Agent) probe(ctx context.Context) error {
	resp, body, err := a.post(ctx, "heartbeat", proto.HeartbeatRequest{AgentVersion: Version, Protocol: proto.Protocol, AgentTime: time.Now().Unix()})
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusConflict {
		return fmt.Errorf("HTTP %d %s", resp.StatusCode, body)
	}
	return nil
}
