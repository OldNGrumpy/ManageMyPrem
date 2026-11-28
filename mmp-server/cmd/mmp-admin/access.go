// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"mmp/server/internal/authn"
	"mmp/server/internal/db"
	"mmp/server/internal/oidc"
	"mmp/server/internal/rbac"
)

// roleCmd is `role list|bind|unbind` (LLD Server 8.2, 12.1 roles and role-bindings; slice 11b, N313): the roles
// with their permissions and every user binding with its source; bind adds a direct binding (refused for a
// totp-level OIDC user when the role holds a step-up action, 8.1); unbind removes one. Audited.
func roleCmd(ctx context.Context, sub string, args []string) {
	fs := flag.NewFlagSet("role "+sub, flag.ExitOnError)
	cfgPath := fs.String("config", "/etc/mmp/server.json", "config")
	name := fs.String("name", "", "bind/unbind: user name (display_name)")
	role := fs.String("role", "", "bind/unbind: role")
	asJSON := fs.Bool("json", false, "list: JSON")
	fs.Parse(args)
	cfg, d := openDB(*cfgPath)
	if err := rbac.EnsureDefaults(ctx, d); err != nil {
		die(err)
	}
	actor := "admin:" + os.Getenv("USER")
	switch sub {
	case "list":
		roles, err := rbac.Roles(ctx, d)
		if err != nil {
			die(err)
		}
		binds, err := rbac.Bindings(ctx, d, "")
		if err != nil {
			die(err)
		}
		if *asJSON {
			b, _ := json.MarshalIndent(map[string]any{"roles": roles, "bindings": binds}, "", "  ")
			fmt.Println(string(b))
			return
		}
		fmt.Println("Roles:")
		for _, r := range roles {
			fmt.Printf("  %-12s %s\n", r.ID, r.Description)
			for _, p := range r.Permissions {
				fmt.Printf("      %s\n", p)
			}
		}
		fmt.Println("Bindings (user, role, source):")
		for _, b := range binds {
			fmt.Printf("  %-30s %-12s %s   %s\n", b.UserName, b.Role, b.Source, b.UserID)
		}
	case "bind", "unbind":
		if *name == "" || *role == "" {
			die(errors.New("role " + sub + " --name USER --role ROLE"))
		}
		u, err := authn.UserByName(ctx, d, *name)
		if err != nil {
			die(fmt.Errorf("user %q: %w", *name, err))
		}
		err = db.Tx(ctx, d, func(tx *sql.Tx) error {
			if sub == "bind" {
				return rbac.BindChecked(ctx, tx, u.ID, *role, actor, oidc.WebAuthnProviders(cfg.Auth.OIDC))
			}
			return rbac.Unbind(ctx, tx, u.ID, *role, actor)
		})
		if err != nil {
			die(err)
		}
		if sub == "bind" {
			fmt.Printf("user %s: role %s bound (direct)\n", u.Name, *role)
		} else {
			fmt.Printf("user %s: role %s removed (a group binding comes back at the next sign-in or sync while the mapping and membership last)\n", u.Name, *role)
		}
	default:
		usage()
	}
}

// oidcCmd is `oidc list|map|unmap|sync` (slice 11b; 12.1 oidc-group-mappings): the configured providers, group
// mappings and OIDC users; map/unmap change a group → role mapping and recompute the bindings of the provider's
// users from their last groups at once; sync runs the 6-hourly directory sync now (it needs the client secret: run
// as root on the server, where systemd-creds can decrypt it).
func oidcCmd(ctx context.Context, sub string, args []string) {
	fs := flag.NewFlagSet("oidc "+sub, flag.ExitOnError)
	cfgPath := fs.String("config", "/etc/mmp/server.json", "config")
	provider := fs.String("provider", "", "map/unmap: provider name (config auth.oidc name)")
	group := fs.String("group", "", "map/unmap: group as the groups claim carries it (Entra: the group's object ID; Keycloak: the group name)")
	role := fs.String("role", "", "map/unmap: role")
	asJSON := fs.Bool("json", false, "list: JSON")
	fs.Parse(args)
	cfg, d := openDB(*cfgPath)
	if err := rbac.EnsureDefaults(ctx, d); err != nil {
		die(err)
	}
	actor := "admin:" + os.Getenv("USER")
	adm := &oidc.Admin{DB: d, Providers: cfg.Auth.OIDC}
	printChanges := func(cs []oidc.Change) {
		for _, c := range cs {
			var n string
			d.QueryRowContext(ctx, "SELECT display_name FROM users WHERE user_id = ?", c.UserID).Scan(&n)
			fmt.Printf("  %s %s: %s\n", c.Op, c.Role, n)
		}
	}
	switch sub {
	case "list":
		maps, err := oidc.Mappings(ctx, d, "")
		if err != nil {
			die(err)
		}
		idents, err := oidc.Identities(ctx, d)
		if err != nil {
			die(err)
		}
		if *asJSON {
			b, _ := json.MarshalIndent(map[string]any{"providers": cfg.Auth.OIDC, "mappings": maps, "identities": idents}, "", "  ")
			fmt.Println(string(b))
			return
		}
		fmt.Println("Providers:")
		if len(cfg.Auth.OIDC) == 0 {
			fmt.Println("  none (config auth.oidc)")
		}
		for _, p := range cfg.Auth.OIDC {
			lvl := "totp"
			if p.PhishingResistant {
				lvl = "webauthn"
			}
			fmt.Printf("  %-12s %s  client %s  level %s  sync %q  redirect %s\n", p.Name, p.Issuer, p.ClientID, lvl, p.Sync, p.RedirectURL)
			if len(p.RequiredClaims) > 0 || len(p.ClaimsRequest) > 0 {
				fmt.Printf("               required claims %v  claims request %s\n", p.RequiredClaims, p.ClaimsRequest)
			}
		}
		fmt.Println("Group mappings:")
		for _, m := range maps {
			fmt.Printf("  %-12s %-40s -> %-10s by %s, %s\n", m.Provider, m.Group, m.Role, m.CreatedBy, time.Unix(m.CreatedAt, 0).UTC().Format("2006-01-02 15:04 UTC"))
		}
		fmt.Println("OIDC users:")
		for _, x := range idents {
			flag := ""
			if x.ReviewFlag {
				flag = " REVIEW"
			}
			fmt.Printf("  %-30s %-8s %s  groups [%s]  last sign-in %s%s\n", x.User, x.State, x.Provider, strings.Join(x.Groups, ", "), when(x.LastLogin), flag)
		}
	case "map", "unmap":
		if *provider == "" || *group == "" || *role == "" {
			die(errors.New("oidc " + sub + " --provider P --group G --role R"))
		}
		var cs []oidc.Change
		var err error
		if sub == "map" {
			cs, err = adm.AddMapping(ctx, *provider, *group, *role, actor)
		} else {
			cs, err = adm.RemoveMapping(ctx, *provider, *group, *role, actor)
		}
		if err != nil {
			die(err)
		}
		fmt.Printf("%s: %s group %s -> %s; %d binding change(s)\n", sub, *provider, *group, *role, len(cs))
		printChanges(cs)
	case "purge": // a provider removed from the config: its mappings and users (audit rows stay)
		if *provider == "" {
			die(errors.New("oidc purge --provider P (after removing P from the config)"))
		}
		users, maps, err := adm.Purge(ctx, *provider, actor)
		if err != nil {
			die(err)
		}
		fmt.Printf("purged provider %s: %d group mapping(s), %d user(s) with their bindings and sessions; audit rows kept\n", *provider, maps, users)
	case "sync":
		svc := oidc.New(cfg.Auth.OIDC, d, nil, log.New(os.Stderr, "", 0))
		res := svc.Sync(ctx)
		if len(res) == 0 {
			fmt.Println("no provider with a group sync (config auth.oidc sync) has its secret here")
		}
		n, err := oidc.DisableStale(ctx, d, time.Now())
		if err != nil {
			die(err)
		}
		fmt.Printf("%d OIDC users unseen for 90 days disabled\n", n)
		for _, r := range res {
			if r.Err != nil {
				die(r.Err)
			}
		}
	default:
		usage()
	}
}

func when(t int64) string {
	if t == 0 {
		return "never"
	}
	return time.Unix(t, 0).UTC().Format("2006-01-02 15:04 UTC")
}
