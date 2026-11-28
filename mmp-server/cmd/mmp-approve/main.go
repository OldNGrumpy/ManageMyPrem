// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// mmp-approve is the approval client (HLD 3.4.5, LLD Common 6.3, Server 7.4, 8.1, 8.4) for the approver's
// workstation, Windows and Linux. It pins the trust root like the clients, downloads a pending request, verifies the
// POLICY chain, baseline, catalog, tasks and device records itself, computes the job digests or the batch root
// itself, shows the operation from that verified data, and signs the APPROVAL (or DEVICE_RECORD) with a WebAuthn
// authenticator through the platform API with origin "mmp-approve:". It signs only digests it computed, and signs in
// with a challenge it builds itself (R215).
//
//	mmp-approve init --server https://NAME:9443 --server-name NAME --tls-ca tls-ca.crt --trust trust.json --user NAME [--backend B]
//	mmp-approve register [--code CODE --user-id ID] [--purpose both|approver|login]
//	mmp-approve login
//	mmp-approve list
//	mmp-approve show ID
//	mmp-approve approve ID [--role approve|request] [--yes]
//	mmp-approve sign-record DEVICE_ID [--yes]
//
// Every command takes --home DIR (default $MMP_APPROVE_HOME, else <user config dir>/mmp-approve). Backends: windows
// (webauthn.dll, Windows), fido2 (libfido2, Linux, built with -tags fido2), soft (TEST ONLY, built with -tags
// mmptest).
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"mmp/common/version"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"text/tabwriter"
	"time"

	"golang.org/x/term"

	"mmp/common/approval"
	"mmp/common/envelope"
	"mmp/server/internal/approveclient"
	"mmp/server/internal/confirm"
)

func die(err error) {
	fmt.Fprintln(os.Stderr, "mmp-approve:", err)
	os.Exit(1)
}

// Config is <home>/config.json.
type Config struct {
	ServerURL       string   `json:"server_url"`
	ServerName      string   `json:"server_name"`
	InstallationID  string   `json:"installation_id"`
	TrustRootKeyIDs []string `json:"trust_root_key_ids"`
	User            string   `json:"user"`
	Backend         string   `json:"backend"`
	Device          string   `json:"fido2_device,omitempty"`
	NoPIN           bool     `json:"no_pin,omitempty"`
	SoftFile        string   `json:"soft_file,omitempty"`
}

type sessionFile struct {
	Session   string `json:"session"`
	UserID    string `json:"user_id"`
	ExpiresAt int64  `json:"expires_at"`
}

func defaultHome() string {
	if h := os.Getenv("MMP_APPROVE_HOME"); h != "" {
		return h
	}
	d, err := os.UserConfigDir()
	if err != nil {
		return ".mmp-approve"
	}
	return filepath.Join(d, "mmp-approve")
}

func defaultBackend() string {
	if runtime.GOOS == "windows" {
		return "windows"
	}
	return "fido2"
}

type app struct {
	home string
	cfg  Config
	cl   *approveclient.Client
	be   approveclient.Backend
	uid  string
}

func load(home string) *app {
	a := &app{home: home}
	b, err := os.ReadFile(filepath.Join(home, "config.json"))
	if err != nil {
		die(fmt.Errorf("%v (run mmp-approve init)", err))
	}
	if err := json.Unmarshal(b, &a.cfg); err != nil {
		die(err)
	}
	ca, err := os.ReadFile(filepath.Join(home, "tls-ca.crt"))
	if err != nil {
		die(err)
	}
	if a.cl, err = approveclient.NewClient(a.cfg.ServerURL, a.cfg.ServerName, ca); err != nil {
		die(err)
	}
	soft := a.cfg.SoftFile
	if soft != "" && !filepath.IsAbs(soft) {
		soft = filepath.Join(home, soft)
	}
	if a.be, err = approveclient.Open(a.cfg.Backend, approveclient.Options{Device: a.cfg.Device, SoftFile: soft, NoPIN: a.cfg.NoPIN, PIN: readPIN}); err != nil {
		die(err)
	}
	return a
}

func readPIN(prompt string) ([]byte, error) {
	if p := os.Getenv("MMP_APPROVE_PIN"); p != "" { // scripted lab runs only
		return []byte(p), nil
	}
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return nil, errors.New("no terminal to read the PIN from")
	}
	fmt.Fprintf(os.Stderr, "%s: ", prompt)
	b, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	return b, err
}

// login reuses a cached session with time left, or signs in.
func (a *app) login(force bool) {
	sp := filepath.Join(a.home, "session.json")
	if !force {
		if b, err := os.ReadFile(sp); err == nil {
			var s sessionFile
			if json.Unmarshal(b, &s) == nil && s.ExpiresAt > time.Now().Unix()+30 {
				a.cl.Session, a.uid = s.Session, s.UserID
				return
			}
		}
	}
	fmt.Fprintf(os.Stderr, "signing in to %s as %s with %s\n", a.cfg.ServerURL, a.cfg.User, a.be.Name())
	r, err := a.cl.Login(a.cfg.User, a.be)
	if err != nil {
		die(fmt.Errorf("sign-in: %w", err))
	}
	a.uid = r.UserID
	b, _ := json.Marshal(sessionFile{Session: r.Session, UserID: r.UserID, ExpiresAt: time.Now().Unix() + int64(r.ExpiresIn)})
	if err := os.WriteFile(sp, b, 0o600); err != nil {
		die(err)
	}
}

func (a *app) verify(id string) *approval.Verified {
	b, err := a.cl.Bundle(id)
	if err != nil {
		die(err)
	}
	v, err := approval.Verify(b, a.cfg.InstallationID, a.cfg.TrustRootKeyIDs, time.Now().Unix())
	if err != nil {
		die(err)
	}
	return v
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: mmp-approve init | register | login | list | show ID | approve ID | sign-record DEVICE_ID (see the package comment)")
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	home := fs.String("home", defaultHome(), "mmp-approve home (config.json, tls-ca.crt, session)")
	switch cmd {
	case "version":
		fmt.Println("mmp-approve", version.Product, version.SourceURL())
	case "init":
		server := fs.String("server", "", "admin API URL, https://NAME:9443")
		name := fs.String("server-name", "", "server name sign-in challenges are bound to (the server's admin.server_name)")
		ca := fs.String("tls-ca", "", "server TLS CA certificate (PEM), pinned")
		trustFile := fs.String("trust", "", "trust.json (installation_id, trust_root_key_ids), as the clients have")
		user := fs.String("user", "", "your user name")
		backend := fs.String("backend", defaultBackend(), "authenticator backend: "+strings.Join(approveclient.Backends(), ", "))
		device := fs.String("fido2-device", "", "fido2: /dev/hidrawN (default: the first authenticator)")
		noPIN := fs.Bool("no-pin", false, "fido2: the authenticator verifies the user itself (no PIN prompt)")
		soft := fs.String("soft-file", "", "soft (TEST ONLY): authenticator file, relative to the home")
		fs.Parse(args)
		if *server == "" || *name == "" || *ca == "" || *trustFile == "" || *user == "" {
			die(errors.New("--server, --server-name, --tls-ca, --trust and --user are required"))
		}
		var t struct {
			InstallationID  string   `json:"installation_id"`
			TrustRootKeyIDs []string `json:"trust_root_key_ids"`
		}
		tb, err := os.ReadFile(*trustFile)
		if err != nil {
			die(err)
		}
		if err := json.Unmarshal(tb, &t); err != nil || t.InstallationID == "" || len(t.TrustRootKeyIDs) == 0 {
			die(fmt.Errorf("trust file: %v", err))
		}
		cab, err := os.ReadFile(*ca)
		if err != nil {
			die(err)
		}
		if err := os.MkdirAll(*home, 0o700); err != nil {
			die(err)
		}
		cfg := Config{ServerURL: strings.TrimSuffix(*server, "/"), ServerName: *name, InstallationID: t.InstallationID,
			TrustRootKeyIDs: t.TrustRootKeyIDs, User: *user, Backend: *backend, Device: *device, NoPIN: *noPIN, SoftFile: *soft}
		b, _ := json.MarshalIndent(cfg, "", "  ")
		if err := os.WriteFile(filepath.Join(*home, "config.json"), b, 0o600); err != nil {
			die(err)
		}
		if err := os.WriteFile(filepath.Join(*home, "tls-ca.crt"), cab, 0o644); err != nil {
			die(err)
		}
		fmt.Printf("mmp-approve configured in %s: %s as %s, installation %s, backend %s\n", *home, cfg.ServerURL, *user, cfg.InstallationID, *backend)
	case "register":
		code := fs.String("code", "", "one-time registration code (mmp-admin user registration-code)")
		uid := fs.String("user-id", "", "your user ID, with --code")
		purpose := fs.String("purpose", "both", "login, approver or both")
		fs.Parse(args)
		a := load(*home)
		target := "me"
		if *code != "" {
			if *uid == "" {
				die(errors.New("--code needs --user-id (printed by mmp-admin user registration-code)"))
			}
			target = *uid
		} else {
			a.login(true) // step-up: a fresh sign-in
		}
		fmt.Fprintf(os.Stderr, "registering a %s credential with %s\n", *purpose, a.be.Name())
		r, err := a.cl.Register(target, *purpose, *code, a.be)
		if err != nil {
			die(err)
		}
		fmt.Printf("credential %s registered (pending) for user %s: alg %d, attestation %s/%s, device_bound %v, aaguid %s\n",
			r.KeyID, r.UserID, r.Alg, r.AttestationFmt, r.AttestationType, r.DeviceBound, r.AAGUID)
		if r.Purpose != "login" {
			fmt.Printf("It approves once a POLICY lists it: mmp-admin export policy --approver-credential %s=approve,request,device_record, then mmp-sign\n", r.KeyID)
		}
	case "login":
		fs.Parse(args)
		a := load(*home)
		a.login(true)
		fmt.Printf("signed in as %s (user %s)\n", a.cfg.User, a.uid)
	case "list":
		fs.Parse(args)
		a := load(*home)
		a.login(false)
		rs, err := a.cl.Requests()
		if err != nil {
			die(err)
		}
		if len(rs) == 0 {
			fmt.Println("no pending requests")
			return
		}
		// KIND: job, batch, device_record or standing_approval; JOBS: jobs the approval covers; APPROVALS:
		// signatures collected so far; BY: who requested it.
		tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "KIND\tID\tJOBS\tAPPROVALS\tBY\tDESCRIPTION")
		for _, r := range rs {
			desc := r.Description
			if r.OutsideWindow {
				desc += "  OUTSIDE WINDOW"
			}
			jobs := "-"
			if r.Jobs > 0 {
				jobs = fmt.Sprint(r.Jobs)
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\t%s\n", r.Kind, r.ID, jobs, r.Approvals, r.CreatedBy, desc)
		}
		tw.Flush()
	case "show":
		fs.Parse(args)
		if fs.NArg() != 1 {
			die(errors.New("show ID"))
		}
		a := load(*home)
		a.login(false)
		fmt.Print(a.verify(fs.Arg(0)).Render(time.Now().Unix()))
	case "approve", "sign-record":
		role := fs.String("role", "approve", "approve, or request (hardened mode: the requester signs first)")
		yes := fs.Bool("yes", false, "sign without asking (the request is still shown)")
		fs.Parse(args)
		if fs.NArg() != 1 {
			die(errors.New(cmd + " ID"))
		}
		a := load(*home)
		a.login(false)
		v := a.verify(fs.Arg(0))
		now := time.Now().Unix()
		fmt.Print(v.Render(now))
		var env *envelope.Envelope
		var digest string
		var err error
		switch {
		case cmd == "sign-record":
			env, digest, err = v.BuildRecord(a.uid)
		case v.Record != nil:
			die(errors.New("this is a device record: use sign-record"))
		case v.Standing != nil:
			env, digest, err = v.BuildStanding(a.uid)
			*role = "standing"
		default:
			env, digest, err = v.Build(*role, a.uid, now)
		}
		if err != nil {
			die(err)
		}
		fmt.Printf("\nsigning %s %s as %s, object digest %s\n", env.Type, *role, a.cfg.User, digest)
		confirm.Require("mmp-approve", confirm.Sign, *yes)
		if err := approveclient.Sign(env, digest, v.Policy.ApprovalRules.RPID, v.Credentials(a.uid), a.be); err != nil {
			die(err)
		}
		res, err := a.cl.Submit(env)
		if err != nil {
			die(err)
		}
		switch {
		case res.Type == "DEVICE_RECORD":
			fmt.Printf("device record signed and imported (%s)\n", res.Digest)
		case res.Type == "STANDING_APPROVAL" && res.Complete:
			fmt.Printf("standing approval signed (%s): active, its jobs need no further approval\n", res.Digest)
		case res.Type == "STANDING_APPROVAL":
			fmt.Printf("standing approval signed (%s); still waiting: %s\n", res.Digest, res.Incomplete)
		case res.Complete:
			fmt.Printf("approval accepted (%s); approvals complete, %d job(s) ready\n", res.Digest, res.JobsReady)
		default:
			fmt.Printf("approval accepted (%s); still waiting: %s\n", res.Digest, res.Incomplete)
		}
	default:
		die(fmt.Errorf("unknown command %s", cmd))
	}
}
