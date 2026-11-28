// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package approveclient

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"mmp/common/approval"
	"mmp/common/envelope"
	"mmp/common/ids"
	"mmp/common/webauthn"
)

// MaxBundle is the largest request bundle mmp-approve reads (LLD Server 12.3).
const MaxBundle = 64 << 20

// Client talks to the admin API over TLS with the server CA pinned. It has no other network code.
type Client struct {
	BaseURL    string // https://host:9443
	ServerName string // the name sign-in challenges are bound to (R215)
	Session    string
	HTTP       *http.Client
}

// NewClient pins caPEM as the only root.
func NewClient(baseURL, serverName string, caPEM []byte) (*Client, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("approveclient: no CA certificate in the TLS CA file")
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}, Proxy: nil}
	return &Client{BaseURL: baseURL, ServerName: serverName, HTTP: &http.Client{Transport: tr, Timeout: 3 * time.Minute}}, nil
}

// APIError is an error answer of the admin API.
type APIError struct {
	Status  int
	Code    string `json:"error"`
	Message string `json:"message"`
}

func (e *APIError) Error() string {
	return fmt.Sprintf("server: %d %s %s", e.Status, e.Code, e.Message)
}

func (c *Client) do(method, path string, body []byte, out any, limit int64) error {
	req, err := http.NewRequest(method, c.BaseURL+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.Session != "" {
		req.Header.Set("Authorization", "Bearer "+c.Session)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return err
	}
	if int64(len(b)) > limit {
		return errors.New("approveclient: answer too large")
	}
	if resp.StatusCode/100 != 2 {
		e := &APIError{Status: resp.StatusCode}
		json.Unmarshal(b, e)
		return e
	}
	if out == nil || resp.StatusCode == http.StatusNoContent {
		return nil
	}
	return json.Unmarshal(b, out)
}

func (c *Client) post(path string, in, out any) error {
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	return c.do("POST", path, b, out, 1<<20)
}

// LoginResult is an issued session.
type LoginResult struct {
	Session   string `json:"session"`
	ExpiresIn int    `json:"expires_in"`
	UserID    string `json:"user_id"`
	User      string `json:"user"`
}

// Login signs in (8.1, R215): it takes the server's nonce and builds the challenge itself,
// webauthn.LoginChallenge(nonce, the server name it is configured with). It never signs the server's bytes.
func (c *Client) Login(user string, b Backend) (*LoginResult, error) {
	var begin struct {
		ChallengeID   string   `json:"challenge_id"`
		Nonce         string   `json:"nonce"`
		RPID          string   `json:"rp_id"`
		CredentialIDs []string `json:"credential_ids"`
	}
	if err := c.post("/admin/v1/auth/webauthn/login/begin", map[string]string{"user": user}, &begin); err != nil {
		return nil, err
	}
	nonce, err := webauthn.B64.DecodeString(begin.Nonce)
	if err != nil {
		return nil, err
	}
	ch, err := webauthn.LoginChallenge(nonce, c.ServerName)
	if err != nil {
		return nil, err
	}
	var allow [][]byte
	for _, s := range begin.CredentialIDs {
		if id, err := webauthn.B64.DecodeString(s); err == nil {
			allow = append(allow, id)
		}
	}
	if len(allow) == 0 {
		return nil, errors.New("approveclient: no sign-in credential registered for this user")
	}
	cdj := ClientData("webauthn.get", ch[:])
	a, err := b.Assert(begin.RPID, cdj, allow)
	if err != nil {
		return nil, err
	}
	var res LoginResult
	err = c.post("/admin/v1/auth/webauthn/login/finish", map[string]any{"challenge_id": begin.ChallengeID, "client": "mmp-approve",
		"assertion": map[string]string{"key_id": ids.WebAuthnKeyID(a.CredentialID), "authenticator_data": webauthn.B64.EncodeToString(a.AuthenticatorData),
			"client_data_json": webauthn.B64.EncodeToString(cdj), "signature": webauthn.B64.EncodeToString(a.Signature)}}, &res)
	if err != nil {
		return nil, err
	}
	c.Session = res.Session
	return &res, nil
}

// Registered is the server's view of a new credential.
type Registered struct {
	KeyID           string `json:"key_id"`
	UserID          string `json:"user_id"`
	Alg             int    `json:"alg"`
	AAGUID          string `json:"aaguid"`
	AttestationFmt  string `json:"attestation_fmt"`
	AttestationType string `json:"attestation_type"`
	DeviceBound     bool   `json:"device_bound"`
	Purpose         string `json:"purpose"`
}

// Register registers a credential (8.4) for userID ("me" with a session, or the user ID with a one-time code).
func (c *Client) Register(userID, purpose, code string, b Backend) (*Registered, error) {
	var begin struct {
		ChallengeID string `json:"challenge_id"`
		Options     struct {
			Challenge string `json:"challenge"`
			RP        struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"rp"`
			User struct {
				ID          string `json:"id"`
				Name        string `json:"name"`
				DisplayName string `json:"displayName"`
			} `json:"user"`
			Params []struct {
				Alg int `json:"alg"`
			} `json:"pubKeyCredParams"`
			Exclude []struct {
				ID string `json:"id"`
			} `json:"excludeCredentials"`
		} `json:"public_key"`
	}
	if err := c.post("/admin/v1/users/"+userID+"/credentials/begin", map[string]string{"purpose": purpose, "registration_code": code}, &begin); err != nil {
		return nil, err
	}
	o := begin.Options
	challenge, err := webauthn.B64.DecodeString(trimPad(o.Challenge))
	if err != nil {
		return nil, fmt.Errorf("approveclient: challenge: %v", err)
	}
	uid, err := webauthn.B64.DecodeString(trimPad(o.User.ID))
	if err != nil {
		return nil, fmt.Errorf("approveclient: user id: %v", err)
	}
	var algs []int
	for _, p := range o.Params {
		algs = append(algs, p.Alg)
	}
	var excl [][]byte
	for _, e := range o.Exclude {
		if id, err := webauthn.B64.DecodeString(trimPad(e.ID)); err == nil {
			excl = append(excl, id)
		}
	}
	cdj := ClientData("webauthn.create", challenge)
	att, err := b.Create(o.RP.ID, o.RP.Name, User{ID: uid, Name: o.User.Name, DisplayName: o.User.DisplayName}, cdj, algs, excl)
	if err != nil {
		return nil, err
	}
	id := webauthn.B64.EncodeToString(att.CredentialID)
	var res Registered
	err = c.post("/admin/v1/users/"+userID+"/credentials/finish", map[string]any{"challenge_id": begin.ChallengeID, "registration_code": code,
		"credential": map[string]any{"id": id, "rawId": id, "type": "public-key", "response": map[string]string{
			"clientDataJSON": webauthn.B64.EncodeToString(cdj), "attestationObject": webauthn.B64.EncodeToString(att.AttestationObject)}}}, &res)
	return &res, err
}

func trimPad(s string) string {
	for len(s) > 0 && s[len(s)-1] == '=' {
		s = s[:len(s)-1]
	}
	return s
}

// Request is one pending request.
type Request struct {
	ID            string `json:"id"`
	Kind          string `json:"kind"`
	Jobs          int    `json:"jobs"`
	TaskDigest    string `json:"task_digest"`
	DeviceID      string `json:"device_id"`
	OutsideWindow bool   `json:"outside_window"`
	CreatedBy     string `json:"created_by"`
	Approvals     int    `json:"approvals"`
	Description   string `json:"description"`
}

// Requests lists the pending requests.
func (c *Client) Requests() ([]Request, error) {
	var out []Request
	return out, c.do("GET", "/admin/v1/approval-requests", nil, &out, 1<<20)
}

// Bundle fetches a request bundle; mmp-approve verifies it with approval.Verify before showing anything.
func (c *Client) Bundle(id string) (*approval.Bundle, error) {
	var b approval.Bundle
	return &b, c.do("GET", "/admin/v1/approval-requests/"+id, nil, &b, MaxBundle)
}

// SubmitResult is the server's answer to a submission.
type SubmitResult struct {
	Type       string `json:"type"`
	Digest     string `json:"digest"`
	Complete   bool   `json:"complete"`
	JobsReady  int    `json:"jobs_ready"`
	Incomplete string `json:"incomplete"`
}

// Submit posts a signed APPROVAL or DEVICE_RECORD.
func (c *Client) Submit(env *envelope.Envelope) (*SubmitResult, error) {
	b, err := env.JSON()
	if err != nil {
		return nil, err
	}
	var res SubmitResult
	return &res, c.do("POST", "/admin/v1/approvals", b, &res, 1<<20)
}

// Sign adds the approver's WebAuthn signature to env: the challenge is env's object digest, computed here from the
// verified data (Common 6.1), with one of the user's credentials from the verified POLICY.
func Sign(env *envelope.Envelope, digest string, rpID string, creds [][]byte, b Backend) error {
	d, err := digestBytes(digest)
	if err != nil {
		return err
	}
	cdj := ClientData("webauthn.get", d)
	a, err := b.Assert(rpID, cdj, creds)
	if err != nil {
		return err
	}
	s := envelope.Sig{Alg: "webauthn", KeyID: ids.WebAuthnKeyID(a.CredentialID), AuthenticatorData: envelope.B64.EncodeToString(a.AuthenticatorData),
		ClientDataJSON: envelope.B64.EncodeToString(cdj), Signature: envelope.B64.EncodeToString(a.Signature)}
	if len(a.UserHandle) > 0 {
		s.UserHandle = envelope.B64.EncodeToString(a.UserHandle)
	}
	env.Sigs = []envelope.Sig{s}
	return nil
}

func digestBytes(d string) ([]byte, error) {
	if len(d) != 71 || d[:7] != "sha256:" {
		return nil, errors.New("approveclient: bad digest")
	}
	b := make([]byte, 32)
	for i := 0; i < 32; i++ {
		var v byte
		for _, c := range d[7+2*i : 9+2*i] {
			v <<= 4
			switch {
			case '0' <= c && c <= '9':
				v |= byte(c - '0')
			case 'a' <= c && c <= 'f':
				v |= byte(c - 'a' + 10)
			default:
				return nil, errors.New("approveclient: bad digest")
			}
		}
		b[i] = v
	}
	return b, nil
}

// CancelOutcome is one job of a cancel answer (N301): its state before and after, or why it is unchanged.
type CancelOutcome struct {
	JobID string `json:"job_id"`
	From  string `json:"from"`
	To    string `json:"to"`
	Note  string `json:"note,omitempty"`
}

// CancelJob cancels one job (POST /admin/v1/jobs/{id}/cancel, N301); the session needs run on the task and device
// and a sign-in within 5 minutes.
func (c *Client) CancelJob(id, reason string) ([]CancelOutcome, error) {
	var out struct {
		Outcomes []CancelOutcome `json:"outcomes"`
	}
	err := c.post("/admin/v1/jobs/"+url.PathEscape(id)+"/cancel", map[string]string{"reason": reason}, &out)
	return out.Outcomes, err
}

// CancelBatch cancels every job of a batch (POST /admin/v1/batches/{id}/cancel, N301).
func (c *Client) CancelBatch(id, reason string) ([]CancelOutcome, error) {
	var out struct {
		Outcomes []CancelOutcome `json:"outcomes"`
	}
	err := c.post("/admin/v1/batches/"+url.PathEscape(id)+"/cancel", map[string]string{"reason": reason}, &out)
	return out.Outcomes, err
}
