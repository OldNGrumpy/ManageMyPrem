// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package main

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"mmp/common/canon"
	"mmp/common/draft"
	"mmp/common/payload"
	"mmp/common/webauthn"
	"mmp/server/internal/authn"
	"mmp/server/internal/ca"
	"mmp/server/internal/config"
	"mmp/server/internal/db"
	"mmp/server/internal/export"
)

// keyEntry is what mmp-sign key new --policy-entry writes.
type keyEntry struct {
	KeyID string `json:"key_id"`
	Pub   string `json:"pub"`
	Name  string `json:"name"`
}

func readJSON(path string, out any) {
	b, err := os.ReadFile(path)
	if err != nil {
		die(err)
	}
	if err := json.Unmarshal(b, out); err != nil {
		die(fmt.Errorf("%s: %w", path, err))
	}
}

func readCanon(path string, out any) {
	b, err := os.ReadFile(path)
	if err != nil {
		die(err)
	}
	if err := canon.Decode(b, out); err != nil {
		die(fmt.Errorf("%s: %w", path, err))
	}
}

func writeDraft(d *draft.Draft, out string) {
	if err := d.Save(out); err != nil {
		die(err)
	}
	dg, _ := d.Digest()
	fmt.Printf("draft %s written to %s (object digest %s)\nnext: mmp-sign review %s; mmp-sign sign --key file:KEY %s; mmp-admin import ENVELOPE\n",
		d.Type, out, dg, out, out)
}

// exportCmd is mmp-admin export policy|baseline|task|catalog|revocation (LLD Server 6.1 step 1).
func exportCmd(ctx context.Context, kind string, args []string) {
	fs := flag.NewFlagSet("export "+kind, flag.ExitOnError)
	cfgPath := fs.String("config", "/etc/mmp/server.json", "config")
	out := fs.String("out", "", "draft file to write")
	ver := fs.Int64("ver", 2, "envelope version of the drafts (N362): 2 signs the digest form (mmp-sign 0.14+); 1 the whole object (mmp-sign 0.13 and older, during the migration)")
	// policy
	base := fs.String("payload", "", "policy: start from this payload JSON instead of the current POLICY")
	rpID := fs.String("rp-id", "", "policy: WebAuthn RP ID of a first POLICY (default: the first public name)")
	mode := fs.String("mode", "", "policy: simple|hardened")
	rootTh := fs.Int64("root-threshold", 0, "policy: trust root threshold")
	ack := fs.Bool("downgrade-ack", false, "policy: set downgrade_ack (needed when the policy lowers security)")
	distinct := fs.Bool("require-distinct-approver", false, "policy: approval_rules.require_distinct_approver (hardened: requester and a different approver)")
	clientOnly := fs.Bool("client-only-approvals", false, "policy: every approval_rules.allowed list = [client] (hardened: mmp-approve only, HLD 3.4.5)")
	deviceBound := fs.Bool("require-device-bound", false, "policy: approval_rules.require_device_bound (Common 6.6)")
	allowNone := fs.Bool("allow-no-approvers", false, "policy: export even if the POLICY leaves no approve-role approver (or, with require_distinct_approver, no approve/request pair of different users) where the current one had them")
	maxAge := fs.Int64("approval-max-age", 0, "policy: approval_rules.approval_max_age_s (approvals still live at most 24 h; jobs waiting for one lapse after not_before + this)")
	var rootKeys, catKeys, catTh, jobKeys, tlsCAs, devCAs, approvers, removeKeys, browserOrigins, browserKinds multi
	fs.Var(&browserOrigins, "browser-origin", "policy: approval_rules.origins.browser, the exact GUI origin with its port, e.g. https://mmp.example.com:9443 (repeat; replaces the list)")
	fs.Var(&browserKinds, "browser-approvals", "policy: allow browser approvals for KIND (job, batch, standing_approval, device_record; repeat). A downgrade (needs --downgrade-ack); refused in hardened mode (Common 6.4)")
	fs.Var(&rootKeys, "root-key", "policy: add a trust root key (mmp-sign key new --policy-entry file; repeat)")
	fs.Var(&catKeys, "catalog-signer", "policy: add a catalog signer (mmp-sign key new --policy-entry file; repeat)")
	fs.Var(&catTh, "catalog-threshold", "policy: RISK=N, risk read-only|change|privileged (repeat)")
	fs.Var(&jobKeys, "job-key", "policy: add a server job key (mmp-admin keys new-job-key --policy-entry file; repeat)")
	fs.Var(&tlsCAs, "server-tls-ca", "policy: add a server TLS CA certificate (PEM; repeat)")
	fs.Var(&devCAs, "device-ca", "policy: add a device CA certificate (PEM; repeat)")
	fs.Var(&approvers, "approver", "policy: add a POLICY.approvers entry from a JSON file (repeat)")
	var approverCreds multi
	fs.Var(&approverCreds, "approver-credential", "policy: add a registered credential as approver, KEY_ID=ROLE[,ROLE...] with roles approve, request, standing, device_record (repeat; LLD Server 8.4 step 5)")
	fs.Var(&removeKeys, "remove-key", "policy: remove a trust root key, catalog signer, job key or approver by key ID (repeat)")
	// baseline
	var classes, removeClasses multi
	fs.Var(&classes, "class", "baseline: NAME (the permissive lab class) or NAME=FILE.json (repeat)")
	fs.Var(&removeClasses, "remove-class", "baseline: drop a class (repeat)")
	// task
	manifest := fs.String("manifest", "", "task: manifest JSON (the TASK payload)")
	body := fs.String("body", "", "task: script body file, replaces the manifest's body")
	// client-update (slice 7)
	art := fs.String("artifact", "", "client-update: the uploaded package's sha256 (mmp-admin artifact upload)")
	origin := fs.String("origin", "", "client-update: artifact origin URL ending in / (default: the artifact listener of the first public name)")
	taskID := fs.String("task-id", "mmp.client-update", "client-update: task_id")
	cuVersion := fs.String("version", "", "client-update: client_target.version, also the TASK version (SemVer); config-item: its version")
	secVersion := fs.Int64("security-version", 1, "client-update: client_target.security_version")
	cuTimeout := fs.Int64("timeout", 3600, "client-update: timeout_s")
	var oses multi
	fs.Var(&oses, "os", "client-update: FAMILY=MIN_VERSION, e.g. windows=10.0 or ubuntu=22.04 (repeat)")
	// catalog
	var active, add, remove multi
	fs.Var(&active, "active", "catalog: the full active list (repeat; default: the current list)")
	fs.Var(&add, "add", "catalog: add an imported item digest (repeat)")
	fs.Var(&remove, "remove", "catalog: remove a digest (repeat)")
	// revocation
	var items multi
	fs.Var(&items, "item", "revocation: KIND:REF, kind task_digest|task_id|config_digest|standing_id|approver_key (repeat)")
	reason := fs.String("reason", "", "revocation: reason")
	ciKind := fs.String("kind", "", "config-item: log_filters|egress_rules")
	ciID := fs.String("item-id", "", "config-item: item_id")
	ciBody := fs.String("body-file", "", "config-item: the body JSON (LLD Client 9)")
	fs.Parse(args)
	if *out == "" {
		die(errors.New("--out required"))
	}
	cfg, d := openDB(*cfgPath)
	if *ver != 1 && *ver != 2 {
		die(errors.New("--ver 1 or 2"))
	}
	x := &export.Exporter{DB: d, InstallationID: cfg.InstallationID, Now: time.Now, Ver: *ver}
	var dr *draft.Draft
	var err error
	switch kind {
	case "policy":
		var bp *payload.Policy
		if *base != "" {
			bp = new(payload.Policy)
			readCanon(*base, bp)
		}
		rp := *rpID
		if rp == "" && len(cfg.PublicNames) > 0 {
			rp = cfg.PublicNames[0]
		}
		var comps []*draft.Draft
		defer func() {
			// N167: the companion drafts of the same signing round, next to the POLICY draft.
			cp := 0
			for _, c := range comps {
				suffix := strings.ToLower(c.Type)
				if c.Type == "REVOCATION" {
					cp++
					suffix = fmt.Sprintf("checkpoint-%d", cp)
				}
				name := strings.TrimSuffix(strings.TrimSuffix(*out, ".json"), ".draft") + "-" + suffix + ".draft.json"
				writeDraft(c, name)
			}
			switch {
			case cp > 0:
				fmt.Println("SIGNING ROUND: sign the POLICY draft and its companions in the same mmp-sign round; import the checkpoint part(s) first (the POLICY anchors them), then the POLICY, then the rest")
			case len(comps) > 0:
				fmt.Println("SIGNING ROUND: sign the POLICY draft and its companions in the same mmp-sign round; import the POLICY first")
			}
		}()
		dr, comps, err = x.PolicyRound(ctx, bp, rp, func(p *payload.Policy) error {
			for _, id := range removeKeys {
				for _, a := range p.Approvers {
					if a.KeyID == id {
						fmt.Printf("--remove-key %s: approver %q (user %s, roles %s)\n", id, a.DisplayName, a.UserID, strings.Join(a.Roles, ","))
					}
				}
				n := len(p.Roots.Keys) + len(p.CatalogSigners) + len(p.ServerJobKeys) + len(p.Approvers)
				p.Roots.Keys = slices.DeleteFunc(p.Roots.Keys, func(k payload.RootKey) bool { return k.KeyID == id })
				p.CatalogSigners = slices.DeleteFunc(p.CatalogSigners, func(k payload.CatalogSigner) bool { return k.KeyID == id })
				p.ServerJobKeys = slices.DeleteFunc(p.ServerJobKeys, func(k payload.JobKey) bool { return k.KeyID == id })
				p.Approvers = slices.DeleteFunc(p.Approvers, func(k webauthn.Approver) bool { return k.KeyID == id })
				if n == len(p.Roots.Keys)+len(p.CatalogSigners)+len(p.ServerJobKeys)+len(p.Approvers) {
					return fmt.Errorf("--remove-key %s: no such key in the policy", id)
				}
			}
			for _, f := range rootKeys {
				var e keyEntry
				readJSON(f, &e)
				p.Roots.Keys = append(p.Roots.Keys, payload.RootKey{KeyID: e.KeyID, Pub: e.Pub})
			}
			for _, f := range catKeys {
				var e keyEntry
				readJSON(f, &e)
				if e.Name == "" {
					e.Name = e.KeyID
				}
				p.CatalogSigners = append(p.CatalogSigners, payload.CatalogSigner{KeyID: e.KeyID, Pub: e.Pub, Name: e.Name})
			}
			for _, t := range catTh {
				r, n, ok := strings.Cut(t, "=")
				v, err := strconv.ParseInt(n, 10, 64)
				if !ok || err != nil || !slices.Contains([]string{"read-only", "change", "privileged"}, r) {
					return fmt.Errorf("--catalog-threshold %q: want RISK=N", t)
				}
				p.CatalogThresholds[r] = v
			}
			for _, f := range jobKeys {
				var k payload.JobKey
				readCanon(f, &k)
				p.ServerJobKeys = append(p.ServerJobKeys, k)
			}
			for _, f := range tlsCAs {
				c, err := ca.ReadCert(f)
				if err != nil {
					return err
				}
				pin, err := export.TLSCA(c.Raw)
				if err != nil {
					return err
				}
				p.ServerTLSCAs = append(p.ServerTLSCAs, pin)
			}
			for _, f := range devCAs {
				c, err := ca.ReadCert(f)
				if err != nil {
					return err
				}
				p.DeviceCAs = append(p.DeviceCAs, base64.RawURLEncoding.EncodeToString(c.Raw))
			}
			for _, f := range approvers {
				var a webauthn.Approver
				readCanon(f, &a)
				p.Approvers = append(p.Approvers, a)
			}
			for _, ac := range approverCreds {
				a, err := approverFromRegistry(ctx, d, ac)
				if err != nil {
					return err
				}
				p.Approvers = slices.DeleteFunc(p.Approvers, func(x webauthn.Approver) bool { return x.KeyID == a.KeyID })
				p.Approvers = append(p.Approvers, a)
			}
			if *mode != "" {
				p.Mode = *mode
			}
			if *rootTh != 0 {
				p.Roots.Threshold = *rootTh
			}
			if *ack {
				t := true
				p.DowngradeAck = &t
			}
			if *maxAge > 0 {
				p.ApprovalRules.ApprovalMaxAgeS = *maxAge
			}
			if *distinct {
				p.ApprovalRules.RequireDistinctApprover = true
			}
			if *deviceBound {
				p.ApprovalRules.RequireDeviceBound = true
			}
			if *clientOnly {
				for k := range p.ApprovalRules.Allowed {
					p.ApprovalRules.Allowed[k] = []string{"client"}
				}
			}
			if len(browserOrigins) > 0 {
				for _, o := range browserOrigins {
					if u, err := url.Parse(o); err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" || u.RawQuery != "" {
						return fmt.Errorf("--browser-origin %q: want https://HOST[:PORT] with nothing after it", o)
					}
				}
				if p.ApprovalRules.Origins == nil {
					p.ApprovalRules.Origins = map[string][]string{}
				}
				p.ApprovalRules.Origins["browser"] = browserOrigins
			}
			for _, k := range browserKinds {
				if p.Mode == "hardened" {
					return errors.New("--browser-approvals: hardened mode allows approvals only from mmp-approve (Common 6.4)")
				}
				if !slices.Contains([]string{"job", "batch", "standing_approval", "device_record"}, k) {
					return fmt.Errorf("--browser-approvals %q: job, batch, standing_approval or device_record", k)
				}
				if !slices.Contains(p.ApprovalRules.Allowed[k], "browser") {
					p.ApprovalRules.Allowed[k] = append(p.ApprovalRules.Allowed[k], "browser")
				}
			}
			return nil
		})
	case "baseline":
		set := map[string]payload.ClassBaseline{}
		for _, c := range classes {
			name, file, hasFile := strings.Cut(c, "=")
			cl := export.LabClass()
			if hasFile {
				readCanon(file, &cl)
			}
			set[name] = cl
		}
		dr, err = x.Baseline(ctx, set, removeClasses)
	case "task":
		if *manifest == "" {
			die(errors.New("--manifest required"))
		}
		var t payload.Task
		readCanon(*manifest, &t)
		if *body != "" {
			b, err := os.ReadFile(*body)
			if err != nil {
				die(err)
			}
			t.Body = string(b)
		}
		dr, err = x.Task(ctx, t)
	case "client-update":
		if *art == "" {
			die(errors.New("--artifact required"))
		}
		sum := strings.TrimPrefix(*art, "sha256:")
		var n int
		if err := d.QueryRowContext(ctx, "SELECT COUNT(*) FROM artifacts WHERE sha256 = ?", sum).Scan(&n); err != nil || n == 0 {
			die(fmt.Errorf("artifact %s not in the store (mmp-admin artifact upload): %v", sum, err))
		}
		t, err2 := clientUpdateTask(cfg, sum, *origin, *taskID, *cuVersion, *secVersion, oses, *cuTimeout)
		if err2 != nil {
			die(err2)
		}
		dr, err = x.Task(ctx, t)
	case "catalog":
		var repl []string
		if len(active) > 0 {
			repl = active
		}
		dr, err = x.Catalog(ctx, repl, add, remove)
	case "revocation":
		var its []payload.RevItem
		for _, it := range items {
			k, r, ok := strings.Cut(it, ":")
			if !ok {
				die(fmt.Errorf("--item %q: want KIND:REF", it))
			}
			its = append(its, payload.RevItem{Kind: k, Ref: r})
		}
		if *reason == "" {
			die(errors.New("--reason required"))
		}
		dr, err = x.Revocation(ctx, its, *reason)
	case "config-item":
		if *ciKind == "" || *ciID == "" || *cuVersion == "" || *ciBody == "" {
			die(errors.New("config-item needs --kind, --item-id, --version and --body-file"))
		}
		b, err := os.ReadFile(*ciBody)
		if err != nil {
			die(err)
		}
		body, err := canon.Canonicalize(b)
		if err != nil {
			die(fmt.Errorf("--body-file: %w", err))
		}
		dr, err = x.ConfigItem(ctx, payload.ConfigItem{ItemID: *ciID, Version: *cuVersion, Kind: *ciKind, Body: body})
	case "checkpoint":
		if *reason == "" {
			*reason = "checkpoint"
		}
		parts, err := x.Checkpoint(ctx, *reason)
		if err != nil {
			die(err)
		}
		for i, p := range parts {
			name := *out
			if len(parts) > 1 {
				name = strings.TrimSuffix(strings.TrimSuffix(*out, ".json"), ".draft") + fmt.Sprintf("-part%d.draft.json", i+1)
			}
			writeDraft(p, name)
		}
		fmt.Printf("checkpoint set: %d part(s); sign each with mmp-sign, then import them in order\n", len(parts))
		return
	default:
		usage()
	}
	if err != nil {
		die(err)
	}
	if kind == "policy" {
		// Safety net for approver removal: checked before anything is written (die skips the companions' defer).
		var next payload.Policy
		pb, err := dr.PayloadBytes()
		if err == nil {
			err = canon.Decode(pb, &next)
		}
		if err != nil {
			die(err)
		}
		cur, err := db.CurrentPolicy(ctx, d)
		if err != nil {
			die(err)
		}
		warning, err := export.ApproverGuard(cur, &next, *allowNone)
		if err != nil {
			die(err)
		}
		if warning != "" {
			fmt.Println(warning)
		}
	}
	writeDraft(dr, *out)
}

// trustFile writes the client's trust.json (LLD Client 2.1) from the server config: the installation, the pinned
// trust root key IDs, the server TLS CA pin and the URLs. The installer writes it in a real deployment.
func trustFile(args []string) {
	fs := flag.NewFlagSet("trust-file", flag.ExitOnError)
	cfgPath := fs.String("config", "/etc/mmp/server.json", "config")
	tlsCA := fs.String("server-tls-ca", "", "server TLS CA certificate (PEM)")
	name := fs.String("server-name", "", "server name")
	agentURL := fs.String("agent-url", "", "agent API URL, default https://NAME:8445/v1/")
	enrollURL := fs.String("enroll-url", "", "enrollment URL, default https://NAME:8444/v1/")
	out := fs.String("out", "", "trust.json to write")
	fs.Parse(args)
	if *tlsCA == "" || *name == "" || *out == "" {
		die(errors.New("--server-tls-ca, --server-name and --out are required"))
	}
	cfg := loadConfig(*cfgPath)
	c, err := ca.ReadCert(*tlsCA)
	if err != nil {
		die(err)
	}
	pin, err := export.TLSCA(c.Raw)
	if err != nil {
		die(err)
	}
	u := *agentURL
	if u == "" {
		u = "https://" + *name + ":8445/v1/"
	}
	eu := *enrollURL
	if eu == "" {
		eu = "https://" + *name + ":8444/v1/"
	}
	b, _ := json.MarshalIndent(map[string]any{"installation_id": cfg.InstallationID, "trust_root_key_ids": cfg.TrustRootKeyIDs,
		"server_tls_ca": pin, "server_name": *name, "agent_url": u, "enroll_url": eu}, "", "  ")
	if err := os.WriteFile(*out, append(b, '\n'), 0o644); err != nil {
		die(err)
	}
	fmt.Printf("trust.json written to %s (trust root %s; server TLS CA pin %s)\n", *out, strings.Join(cfg.TrustRootKeyIDs, ", "), pin.SPKISHA256)
}

// approverFromRegistry builds a POLICY.approvers entry from a registered credential (webauthn_credentials):
// public key as SPKI, alg, device_bound and AAGUID as the registration verified them (8.4 step 5). The trust root
// signer sees them in mmp-sign review.
func approverFromRegistry(ctx context.Context, d *sql.DB, spec string) (webauthn.Approver, error) {
	keyID, roles, ok := strings.Cut(spec, "=")
	if !ok || roles == "" {
		return webauthn.Approver{}, fmt.Errorf("--approver-credential %q: want KEY_ID=ROLE[,ROLE]", spec)
	}
	cs, err := authn.Credentials(ctx, d, "")
	if err != nil {
		return webauthn.Approver{}, err
	}
	for _, c := range cs {
		if c.KeyID != keyID {
			continue
		}
		if c.Purpose == "login" {
			return webauthn.Approver{}, fmt.Errorf("credential %s is registered for sign-in only", keyID)
		}
		u, err := authn.UserByID(ctx, d, c.UserID)
		if err != nil {
			return webauthn.Approver{}, err
		}
		a := webauthn.Approver{KeyID: c.KeyID, UserID: c.UserID, DisplayName: u.Name, CredentialID: c.CredentialID, Alg: c.Alg,
			PublicKeySPKI: c.PublicKeySPKI, DeviceBound: c.DeviceBound, AAGUID: c.AAGUID, Roles: strings.Split(roles, ",")}
		return a, nil
	}
	return webauthn.Approver{}, fmt.Errorf("no registered credential %s", keyID)
}

func loadConfig(path string) *config.Config {
	cfg, err := config.Load(path)
	if err != nil {
		die(err)
	}
	return cfg
}
