// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package authn

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"sync"

	"mmp/common/ids"
	"mmp/common/refusal"
	"mmp/common/webauthn"
	"mmp/server/internal/audit"
	"mmp/server/internal/db"
)

// NativeOrigin is mmp-approve's origin (Common 6.3).
const NativeOrigin = "mmp-approve:"

// LoginBegin is the server's half of a sign-in ceremony: a single-use 32-byte nonce, the RP ID and the credential
// IDs the user may sign in with (purpose login or both). mmp-approve builds the challenge itself with
// webauthn.LoginChallenge(nonce, its configured server name) and never signs these bytes directly (R215).
type LoginBegin struct {
	ChallengeID   string   `json:"challenge_id"`
	Nonce         string   `json:"nonce"`
	RPID          string   `json:"rp_id"`
	CredentialIDs []string `json:"credential_ids"`
}

// BeginLogin starts a sign-in for the named user. An unknown or disabled user gets a nonce and no credentials.
func (s *Service) BeginLogin(ctx context.Context, user string) (*LoginBegin, error) {
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	b := &LoginBegin{ChallengeID: ids.NewUUIDv7(), Nonce: webauthn.B64.EncodeToString(nonce), RPID: s.RPID, CredentialIDs: []string{}}
	rows, err := s.DB.QueryContext(ctx, `SELECT c.credential_id FROM webauthn_credentials c JOIN users u ON u.user_id = c.user_id
		WHERE u.display_name = ? AND u.state = 'active' AND c.purpose IN ('login', 'both') ORDER BY c.created_at`, user)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var c string
		rows.Scan(&c)
		b.CredentialIDs = append(b.CredentialIDs, c)
	}
	rows.Close()
	_, err = s.DB.ExecContext(ctx, "INSERT INTO auth_challenges (challenge_id, purpose, nonce, expires_at) VALUES (?, 'login', ?, ?)",
		b.ChallengeID, nonce, s.now()+ChallengeTTL)
	return b, err
}

// Assertion is a WebAuthn assertion as mmp-approve or a browser sends it (base64url members).
type Assertion struct {
	KeyID             string `json:"key_id"`
	AuthenticatorData string `json:"authenticator_data"`
	ClientDataJSON    string `json:"client_data_json"`
	Signature         string `json:"signature"`
	UserHandle        string `json:"user_handle,omitempty"`
}

// LoginResult is an issued session.
type LoginResult struct {
	Session   string `json:"session"`
	ExpiresIn int    `json:"expires_in"`
	UserID    string `json:"user_id"`
	User      string `json:"user"`
}

// candidates are the sign-in credentials (8.1, HLD R217): purpose login or both, pending or active, of active users;
// never POLICY.approvers.
func (s *Service) candidates(ctx context.Context, q db.Querier, keyID string) ([]webauthn.Approver, map[string]uint32, error) {
	rows, err := q.QueryContext(ctx, `SELECT c.key_id, c.user_id, u.display_name, c.credential_id, c.alg, c.public_key_spki, c.device_bound,
		c.sign_count FROM webauthn_credentials c JOIN users u ON u.user_id = c.user_id
		WHERE c.key_id = ? AND u.state = 'active' AND c.purpose IN ('login', 'both')`, keyID)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var out []webauthn.Approver
	counts := map[string]uint32{}
	for rows.Next() {
		var a webauthn.Approver
		var spki []byte
		var count int64
		if err := rows.Scan(&a.KeyID, &a.UserID, &a.DisplayName, &a.CredentialID, &a.Alg, &spki, &a.DeviceBound, &count); err != nil {
			return nil, nil, err
		}
		a.PublicKeySPKI = webauthn.B64.EncodeToString(spki)
		out = append(out, a)
		counts[a.KeyID] = uint32(count)
	}
	return out, counts, rows.Err()
}

func (s *Service) loginRules() webauthn.Rules {
	return webauthn.Rules{RPID: s.RPID, Origins: map[string][]string{"client": {NativeOrigin}, "browser": s.Origins}}
}

// FinishLogin verifies a sign-in assertion with webauthn.VerifyLogin against the registry candidates and the
// challenge's nonce, bound to the server's own name, and issues a session for the credential's user. The nonce is
// single use. Failures are audited and rate limited (5 per 15 minutes per source, 12.3).
func (s *Service) FinishLogin(ctx context.Context, challengeID, client, source string, a Assertion) (*LoginResult, error) {
	if !s.lim().allow(source, s.now()) {
		return nil, ErrRateLimited
	}
	fail := func(reason string, code refusal.Code) (*LoginResult, error) {
		s.lim().fail(source, s.now())
		db.Tx(ctx, s.DB, func(tx *sql.Tx) error {
			return audit.Append(ctx, tx, "anonymous@"+source, "auth.login_failed", a.KeyID, map[string]any{"reason": reason, "code": string(code)})
		})
		return nil, ErrUnauthorized
	}
	if client != "mmp-approve" && client != "browser" && client != "cli" {
		client = "cli"
	}
	var nonce []byte
	res, err := s.DB.ExecContext(ctx, `UPDATE auth_challenges SET used_at = ? WHERE challenge_id = ? AND purpose = 'login'
		AND used_at IS NULL AND expires_at >= ?`, s.now(), challengeID, s.now())
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return fail("challenge unknown, used or expired", refusal.ApprovalInvalid)
	}
	if err := s.DB.QueryRowContext(ctx, "SELECT nonce FROM auth_challenges WHERE challenge_id = ?", challengeID).Scan(&nonce); err != nil {
		return nil, err
	}
	cands, counts, err := s.candidates(ctx, s.DB, a.KeyID)
	if err != nil {
		return nil, err
	}
	if len(cands) == 0 {
		return fail("no sign-in credential with this key (unknown, approver-only, or user not active)", refusal.ApprovalInvalid)
	}
	e := webauthn.Entry{KeyID: a.KeyID, AuthenticatorData: a.AuthenticatorData, ClientDataJSON: a.ClientDataJSON, Signature: a.Signature, UserHandle: a.UserHandle}
	r, code, verr := webauthn.VerifyLogin(e, cands, s.loginRules(), nonce, s.ServerName, counts[a.KeyID])
	if code != refusal.OK {
		return fail(verr.Error(), code)
	}
	if (client == "browser") != (r.Origin != NativeOrigin) && client != "cli" {
		// A GUI cookie session comes from a browser assertion, an mmp-approve session from mmp-approve's origin.
		return fail("origin "+r.Origin+" doesn't match client "+client, refusal.ApprovalOrigin)
	}
	var out LoginResult
	err = db.Tx(ctx, s.DB, func(tx *sql.Tx) error {
		tok, err := s.newSession(ctx, tx, r.UserID, client)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE webauthn_credentials SET sign_count = GREATEST(sign_count, ?) WHERE key_id = ?", r.SignCount, r.KeyID); err != nil {
			return err
		}
		tx.ExecContext(ctx, "UPDATE users SET last_seen_at = NOW(6) WHERE user_id = ?", r.UserID)
		var name string
		var bg bool
		tx.QueryRowContext(ctx, "SELECT display_name, break_glass FROM users WHERE user_id = ?", r.UserID).Scan(&name, &bg)
		out = LoginResult{Session: tok, ExpiresIn: SessionTTL, UserID: r.UserID, User: name}
		return audit.Append(ctx, tx, "user:"+r.UserID, "auth.login", r.KeyID, map[string]any{"client": client, "origin": r.Origin,
			"counter_regression": r.CounterRegression, "break_glass": bg})
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// ErrRateLimited: too many failed sign-ins from this source.
var ErrRateLimited = errors.New("authn: too many failed sign-ins, try later")

// limiter counts failed sign-ins per source in memory (12.3; per node, as the LLD allows).
type limiter struct {
	mu    sync.Mutex
	fails map[string][]int64
}

func (s *Service) lim() *limiter {
	s.limOnce.Do(func() { s.limiter = &limiter{fails: map[string][]int64{}} })
	return s.limiter
}

func (l *limiter) recent(src string, now int64) []int64 {
	var keep []int64
	for _, t := range l.fails[src] {
		if now-t < failWindow {
			keep = append(keep, t)
		}
	}
	l.fails[src] = keep
	return keep
}

func (l *limiter) allow(src string, now int64) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.recent(src, now)) < maxLoginFails
}

func (l *limiter) fail(src string, now int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.fails[src] = append(l.recent(src, now), now)
}
