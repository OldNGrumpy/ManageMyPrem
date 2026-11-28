// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package executor

import (
	"context"
	"crypto/x509"
	"database/sql"

	"mmp/client/executor/ipcsrv"
	"mmp/client/internal/cngkey"
	"mmp/common/envelope"
	"mmp/common/ids"
	"mmp/common/ipc"
)

// agentKeyCreate makes a new CNG key for the Windows agent's TLS identity (N173, LLD Client 2.2): the TPM when the
// Platform Crypto Provider takes it, else the software KSP; usable by the MMPAgent service SID only (and SYSTEM,
// Administrators). It is recorded with its SPKI, so STATUS.key_storage can say tpm truthfully (N149).
func (x *Executor) agentKeyCreate(ctx context.Context) (*ipc.AgentKeyResp, error) {
	if x.AgentSID == "" {
		return nil, &ipcsrv.OpError{Code: "E_UNKNOWN_OP"} // Linux: the agent's key is a 0600 file (N348)
	}
	ref, err := cngkey.Create("MMP-agent-"+ids.NewUUIDv7(), x.AgentSID)
	if err != nil {
		x.Log.Printf("agent_key_create: %v", err)
		return nil, &ipcsrv.OpError{Code: "E_KEY"}
	}
	k, err := cngkey.Open(ref)
	if err != nil {
		cngkey.Delete(ref)
		x.Log.Printf("agent_key_create: open %s: %v", ref.Name, err)
		return nil, &ipcsrv.OpError{Code: "E_KEY"}
	}
	spki, err := x509.MarshalPKIXPublicKey(k.Public())
	if c, ok := k.(interface{ Close() }); ok {
		c.Close()
	}
	if err != nil {
		cngkey.Delete(ref)
		return nil, err
	}
	err = x.Store.Tx(ctx, func(tx *sql.Tx) error {
		_, err := tx.Exec("INSERT INTO agent_keys (name, provider, storage, spki, created_at) VALUES (?, ?, ?, ?, ?)",
			ref.Name, ref.Provider, ref.Storage, envelope.B64.EncodeToString(spki), x.Now())
		return err
	})
	if err != nil {
		cngkey.Delete(ref)
		return nil, err
	}
	x.Log.Printf("agent TLS key %s created (%s, %s)", ref.Name, ref.Provider, ref.Storage)
	return &ipc.AgentKeyResp{Provider: ref.Provider, Name: ref.Name, Storage: ref.Storage}, nil
}

// agentKeyDelete deletes an agent key this executor created (the agent's replaced key after a renewal). Only names
// in agent_keys, and never the key the agent last reported as its current one.
func (x *Executor) agentKeyDelete(ctx context.Context, name string) error {
	if x.AgentSID == "" {
		return &ipcsrv.OpError{Code: "E_UNKNOWN_OP"}
	}
	var ref cngkey.Ref
	var spki string
	if err := x.Store.DB.QueryRow("SELECT name, provider, storage, spki FROM agent_keys WHERE name = ?", name).
		Scan(&ref.Name, &ref.Provider, &ref.Storage, &spki); err != nil {
		return &ipcsrv.OpError{Code: "E_NOT_FOUND"}
	}
	x.agentKeyMu.Lock()
	current := x.agentKey == spki
	x.agentKeyMu.Unlock()
	if current {
		return &ipcsrv.OpError{Code: "E_KEY_IN_USE"}
	}
	if err := cngkey.Delete(&ref); err != nil {
		x.Log.Printf("agent_key_delete %s: %v", name, err)
	}
	return x.Store.Tx(ctx, func(tx *sql.Tx) error {
		_, err := tx.Exec("DELETE FROM agent_keys WHERE name = ?", name)
		return err
	})
}
