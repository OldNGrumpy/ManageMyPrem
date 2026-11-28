// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package authn is admin authentication (LLD Server 8.1, 8.4) for slice 2b: local users, the WebAuthn login
// registry (webauthn_credentials), sign-in with webauthn.LoginChallenge/VerifyLogin (R215, R217), short-lived bearer
// sessions for mmp-approve, step-up, one-time registration codes, and approver credential registration with
// attestation verified by go-webauthn. TOTP, OIDC, browser cookies and the GUI come later.
package authn

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"mmp/common/ids"
	"mmp/server/internal/audit"
	"mmp/server/internal/db"
)

// Session lifetimes (8.1): mmp-approve gets a 15-minute bearer session; a browser (GUI cookie) session ends after 15
// minutes without a request or 8 hours after sign-in; step-up needs a sign-in within 5 minutes.
const (
	SessionTTL     = 15 * 60
	BrowserIdle    = 15 * 60
	BrowserMaxLife = 8 * 3600
	StepUpWindow   = 5 * 60
	ChallengeTTL   = 120
	RegCodeTTL     = 24 * 3600
	maxLoginFails  = 5
	failWindow     = 15 * 60
)

// User is a users row.
type User struct {
	ID, Name, Kind, State string
	BreakGlass            bool
}

// Service is the authentication service for one installation.
type Service struct {
	DB  *sql.DB
	Now func() time.Time
	// RPID and ServerName as in config.Admin; Origins are the browser origins (mmp-approve: is added).
	RPID, ServerName string
	Origins          []string
	// AttestationRoots, when non-nil, anchor device-bound attestation (8.4; N163).
	AttestationRoots *x509Pool
	limiter          *limiter
	limOnce          sync.Once
}

func (s *Service) now() int64 {
	if s.Now == nil {
		return time.Now().Unix()
	}
	return s.Now().Unix()
}

// ErrUnauthorized is a failed sign-in or an invalid session; the caller answers 401 without detail.
var ErrUnauthorized = errors.New("authn: unauthorized")

func hashHex(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func token() (string, []byte) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b), b
}

// CreateUser adds a local user (mmp-admin user add).
func (s *Service) CreateUser(ctx context.Context, name string, breakGlass bool) (*User, error) {
	u := &User{ID: ids.NewUUIDv7(), Name: name, Kind: "local", State: "active", BreakGlass: breakGlass}
	err := db.Tx(ctx, s.DB, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "INSERT INTO users (user_id, display_name, kind, state, break_glass) VALUES (?, ?, 'local', 'active', ?)",
			u.ID, name, breakGlass); err != nil {
			return err
		}
		return audit.Append(ctx, tx, "mmp-admin", "user.create", u.ID, map[string]any{"name": name, "break_glass": breakGlass})
	})
	return u, err
}

// UserByName looks a user up by display name.
func UserByName(ctx context.Context, q db.Querier, name string) (*User, error) {
	var u User
	err := q.QueryRowContext(ctx, "SELECT user_id, display_name, kind, state, break_glass FROM users WHERE display_name = ?", name).
		Scan(&u.ID, &u.Name, &u.Kind, &u.State, &u.BreakGlass)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, db.ErrNotFound
	}
	return &u, err
}

// UserByID looks a user up by ID.
func UserByID(ctx context.Context, q db.Querier, id string) (*User, error) {
	var u User
	err := q.QueryRowContext(ctx, "SELECT user_id, display_name, kind, state, break_glass FROM users WHERE user_id = ?", id).
		Scan(&u.ID, &u.Name, &u.Kind, &u.State, &u.BreakGlass)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, db.ErrNotFound
	}
	return &u, err
}

// ErrOIDCApproverOnly: an OIDC account may register approver keys only (N338, decided 25 Nov). A local
// sign-in credential would outlive the provider's control of the account (disable, groups), the link N315 avoids.
var ErrOIDCApproverOnly = errors.New("an OIDC account (signs in through its provider) can only get an approver key: use purpose approver, not login or both")

// CheckPurpose refuses purpose login or both for an OIDC account (N338).
func CheckPurpose(ctx context.Context, q db.Querier, userID, purpose string) error {
	if purpose == "approver" {
		return nil
	}
	var kind string
	if err := q.QueryRowContext(ctx, "SELECT kind FROM users WHERE user_id = ?", userID).Scan(&kind); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return db.ErrNotFound
		}
		return err
	}
	if kind == "oidc" {
		return ErrOIDCApproverOnly
	}
	return nil
}

// RegistrationCode issues a one-time code that lets the user register one credential without a session (the
// bootstrap of a user's first credential; N162). Only the hash is stored; the code is shown once.
func (s *Service) RegistrationCode(ctx context.Context, userID, purpose, actor string) (string, error) {
	if purpose != "login" && purpose != "approver" && purpose != "both" {
		return "", fmt.Errorf("authn: purpose %q", purpose)
	}
	if err := CheckPurpose(ctx, s.DB, userID, purpose); err != nil {
		return "", err
	}
	code, raw := token()
	err := db.Tx(ctx, s.DB, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO registration_codes (code_hash, user_id, purpose, created_by, expires_at)
			VALUES (?, ?, ?, ?, ?)`, hashHex(raw), userID, purpose, actor, s.now()+RegCodeTTL); err != nil {
			return err
		}
		return audit.Append(ctx, tx, actor, "user.registration_code", userID, map[string]any{"purpose": purpose})
	})
	return code, err
}

// Code is an unused, unexpired registration code (only its hash is stored).
type Code struct {
	HashPrefix, UserID, User, Purpose, CreatedBy string
	ExpiresAt                                    int64
}

// OpenCodes lists the unused, unexpired registration codes.
func (s *Service) OpenCodes(ctx context.Context) ([]Code, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT LEFT(r.code_hash, 12), r.user_id, COALESCE(u.display_name, ''), r.purpose, r.created_by, r.expires_at
		FROM registration_codes r LEFT JOIN users u ON u.user_id = r.user_id WHERE r.used_at IS NULL AND r.expires_at > ? ORDER BY r.expires_at`, s.now())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Code
	for rows.Next() {
		var c Code
		if err := rows.Scan(&c.HashPrefix, &c.UserID, &c.User, &c.Purpose, &c.CreatedBy, &c.ExpiresAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// RevokeCode ends an unused registration code by a prefix of its hash (at least 8 hex characters, exactly one
// match); audited user.registration_code_revoked.
func (s *Service) RevokeCode(ctx context.Context, hashPrefix, actor string) (*Code, error) {
	if len(hashPrefix) < 8 {
		return nil, errors.New("authn: give at least 8 characters of the code hash")
	}
	var c Code
	err := db.Tx(ctx, s.DB, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT code_hash, user_id, purpose, created_by, expires_at FROM registration_codes
			WHERE code_hash LIKE CONCAT(?, '%') AND used_at IS NULL AND expires_at > ? FOR UPDATE`, hashPrefix, s.now())
		if err != nil {
			return err
		}
		var hashes []string
		for rows.Next() {
			var h string
			if err := rows.Scan(&h, &c.UserID, &c.Purpose, &c.CreatedBy, &c.ExpiresAt); err != nil {
				rows.Close()
				return err
			}
			hashes = append(hashes, h)
		}
		rows.Close()
		if len(hashes) != 1 {
			return fmt.Errorf("authn: %d open codes match %s", len(hashes), hashPrefix)
		}
		c.HashPrefix = hashes[0][:12]
		if _, err := tx.ExecContext(ctx, "UPDATE registration_codes SET expires_at = ? WHERE code_hash = ?", s.now(), hashes[0]); err != nil {
			return err
		}
		return audit.Append(ctx, tx, actor, "user.registration_code_revoked", c.UserID, map[string]any{"code_hash_prefix": c.HashPrefix,
			"purpose": c.Purpose, "created_by": c.CreatedBy})
	})
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// Session is a valid admin session.
type Session struct {
	UserID, AuthLevel, Client string
	AuthAt, CreatedAt         int64
}

// StepUp reports whether the session signed in with WebAuthn within the step-up window (8.1).
func (s *Session) StepUp(now int64) bool {
	return s.AuthLevel == "webauthn" && now-s.AuthAt <= StepUpWindow
}

func (s *Service) newSession(ctx context.Context, tx *sql.Tx, userID, client string) (string, error) {
	tok, raw := token()
	now := s.now()
	_, err := tx.ExecContext(ctx, `INSERT INTO sessions (session_id_hash, user_id, auth_level, auth_at, created_at, last_seen_at, client)
		VALUES (?, ?, 'webauthn', ?, ?, ?, ?)`, hashHex(raw), userID, now, now, now, client)
	return tok, err
}

// NewSessionAt issues a session with an explicit auth level (webauthn or totp) and sign-in time: the OIDC sign-in
// (8.1: webauthn when the provider's required claims assert phishing-resistant MFA, else totp).
// oidcProvider and idToken are kept with the session for the provider's RP-initiated logout (id_token_hint).
func (s *Service) NewSessionAt(ctx context.Context, tx *sql.Tx, userID, client, level string, authAt int64, oidcProvider, idToken string) (string, error) {
	if level != "webauthn" && level != "totp" {
		return "", fmt.Errorf("authn: auth level %q", level)
	}
	tok, raw := token()
	now := s.now()
	var prov, idt any
	if oidcProvider != "" {
		prov, idt = oidcProvider, idToken
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO sessions (session_id_hash, user_id, auth_level, auth_at, created_at, last_seen_at, client, oidc_provider, id_token)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, hashHex(raw), userID, level, authAt, now, now, client, prov, idt)
	return tok, err
}

// SessionOIDC returns the OIDC provider and ID token of a session ("" for a WebAuthn session or an unknown token).
func (s *Service) SessionOIDC(ctx context.Context, tok string) (string, string) {
	raw, err := hex.DecodeString(tok)
	if err != nil || len(raw) != 32 {
		return "", ""
	}
	var prov, idt sql.NullString
	s.DB.QueryRowContext(ctx, "SELECT oidc_provider, id_token FROM sessions WHERE session_id_hash = ?", hashHex(raw)).Scan(&prov, &idt)
	return prov.String, idt.String
}

// Lookup returns the session for a bearer token or GUI cookie. mmp-approve sessions end 15 minutes after sign-in;
// browser sessions after 15 idle minutes or 8 hours (8.1).
func (s *Service) Lookup(ctx context.Context, tok string) (*Session, error) {
	raw, err := hex.DecodeString(tok)
	if err != nil || len(raw) != 32 {
		return nil, ErrUnauthorized
	}
	var se Session
	var lastSeen int64
	err = s.DB.QueryRowContext(ctx, `SELECT s.user_id, s.auth_level, s.client, s.auth_at, s.created_at, s.last_seen_at FROM sessions s
		JOIN users u ON u.user_id = s.user_id WHERE s.session_id_hash = ? AND u.state = 'active'`, hashHex(raw)).
		Scan(&se.UserID, &se.AuthLevel, &se.Client, &se.AuthAt, &se.CreatedAt, &lastSeen)
	if err != nil {
		return nil, ErrUnauthorized
	}
	now := s.now()
	if se.Client == "browser" {
		if now-lastSeen > BrowserIdle || now-se.CreatedAt > BrowserMaxLife {
			return nil, ErrUnauthorized
		}
	} else if now-se.CreatedAt > SessionTTL {
		return nil, ErrUnauthorized
	}
	s.DB.ExecContext(ctx, "UPDATE sessions SET last_seen_at = ? WHERE session_id_hash = ?", s.now(), hashHex(raw))
	return &se, nil
}

// SessionKey is the stored key (hash) of a session token, "" for a malformed one.
func SessionKey(tok string) string {
	raw, err := hex.DecodeString(tok)
	if err != nil || len(raw) != 32 {
		return ""
	}
	return hashHex(raw)
}

// LogoutKey ends the session with this key (SessionKey) if it belongs to userID.
func (s *Service) LogoutKey(ctx context.Context, key, userID string) {
	if key != "" {
		s.DB.ExecContext(ctx, "DELETE FROM sessions WHERE session_id_hash = ? AND user_id = ?", key, userID)
	}
}

// RebindPending moves the GUI's pending step-up actions (auth_challenges purpose pending, N336) of a replaced
// session to its successor: a step-up replaces the session.
func RebindPending(ctx context.Context, q db.Querier, userID, oldKey, newKey string) error {
	if oldKey == "" || newKey == "" {
		return nil
	}
	_, err := q.ExecContext(ctx, "UPDATE auth_challenges SET nonce = ? WHERE purpose = 'pending' AND user_id = ? AND nonce = ? AND used_at IS NULL",
		[]byte(newKey), userID, []byte(oldKey))
	return err
}

// Logout ends a session.
func (s *Service) Logout(ctx context.Context, tok string) {
	if raw, err := hex.DecodeString(tok); err == nil {
		s.DB.ExecContext(ctx, "DELETE FROM sessions WHERE session_id_hash = ?", hashHex(raw))
	}
}
