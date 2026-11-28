// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package oidc

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"golang.org/x/oauth2/clientcredentials"

	"mmp/server/internal/audit"
	"mmp/server/internal/db"
)

// GraphBase is Microsoft Graph (a test points it at a fake).
var GraphBase = "https://graph.microsoft.com/v1.0"

// errGone: the user no longer exists in the directory.
var errGone = errors.New("user not in the directory")

// directory returns an HTTP client with an app token of the provider's client (client-credentials grant).
func (p *Provider) directory(ctx context.Context) (*http.Client, error) {
	op, _, err := p.discover()
	if err != nil {
		return nil, err
	}
	cc := clientcredentials.Config{ClientID: p.Cfg.ClientID, ClientSecret: p.secret, TokenURL: op.Endpoint().TokenURL}
	switch p.Cfg.Sync {
	case "entra":
		cc.Scopes = []string{"https://graph.microsoft.com/.default"}
	case "keycloak": // Keycloak 26.8+: the admin API wants its audience, from the client's optional scope kc-admin-api
		cc.Scopes = []string{"kc-admin-api"}
	}
	return cc.Client(p.ctx(ctx)), nil
}

func getJSON(ctx context.Context, c *http.Client, u string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if resp.StatusCode == http.StatusNotFound {
		return errGone
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s: %.300s", u, resp.Status, body)
	}
	return json.Unmarshal(body, v)
}

// entraMembers lists the user object IDs in a group, transitively (Graph: GroupMember.Read.All, application).
func entraMembers(ctx context.Context, c *http.Client, group string) (map[string]bool, error) {
	out := map[string]bool{}
	u := GraphBase + "/groups/" + url.PathEscape(group) + "/transitiveMembers/microsoft.graph.user?$select=id&$top=999"
	for u != "" {
		var page struct {
			Value []struct {
				ID string `json:"id"`
			} `json:"value"`
			Next string `json:"@odata.nextLink"`
		}
		if err := getJSON(ctx, c, u, &page); err != nil {
			if errors.Is(err, errGone) {
				return out, nil // a deleted group has no members
			}
			return nil, err
		}
		for _, m := range page.Value {
			out[m.ID] = true
		}
		u = page.Next
	}
	return out, nil
}

// groupsFromDirectory returns the mapped groups the user belongs to, from the directory (Entra groups overage).
func (s *Service) groupsFromDirectory(ctx context.Context, p *Provider, dirID string) ([]string, error) {
	c, err := p.directory(ctx)
	if err != nil {
		return nil, err
	}
	maps, err := mappings(ctx, s.DB, p.Cfg.Name)
	if err != nil {
		return nil, err
	}
	var out []string
	done := map[string]bool{}
	for _, m := range maps {
		if done[m.Group] {
			continue
		}
		done[m.Group] = true
		mem, err := entraMembers(ctx, c, m.Group)
		if err != nil {
			return nil, err
		}
		if mem[dirID] {
			out = append(out, m.Group)
		}
	}
	sort.Strings(out)
	return out, nil
}

// keycloakGroups returns a user's group names (Keycloak admin REST API; the client's service account needs the
// realm-management role view-users). A deleted or disabled user has none.
func keycloakGroups(ctx context.Context, c *http.Client, issuer, userID string) ([]string, error) {
	i := strings.Index(issuer, "/realms/")
	if i < 0 {
		return nil, fmt.Errorf("keycloak issuer %s has no /realms/", issuer)
	}
	base := issuer[:i] + "/admin" + issuer[i:]
	var user struct {
		Enabled bool `json:"enabled"`
	}
	if err := getJSON(ctx, c, base+"/users/"+url.PathEscape(userID), &user); err != nil {
		if errors.Is(err, errGone) {
			return nil, nil
		}
		return nil, err
	}
	if !user.Enabled {
		return nil, nil
	}
	var gs []struct {
		Name string `json:"name"`
	}
	if err := getJSON(ctx, c, base+"/users/"+url.PathEscape(userID)+"/groups?briefRepresentation=true&max=1000", &gs); err != nil {
		if errors.Is(err, errGone) {
			return nil, nil
		}
		return nil, err
	}
	var out []string
	for _, g := range gs {
		out = append(out, g.Name)
	}
	sort.Strings(out)
	return out, nil
}

// SyncResult counts one provider's sync.
type SyncResult struct {
	Provider       string
	Users, Changes int
	Err            error
}

// Sync recomputes the group bindings of every identity of every provider with a directory sync (8.1, every 6
// hours): Entra through Microsoft Graph (membership of the mapped groups), Keycloak through its admin API. A
// provider whose directory can't be reached keeps its bindings until the next run (logged).
func (s *Service) Sync(ctx context.Context) []SyncResult {
	var out []SyncResult
	for _, p := range s.Providers {
		if p.Cfg.Sync == "" {
			continue
		}
		r := SyncResult{Provider: p.Cfg.Name}
		r.Users, r.Changes, r.Err = s.syncProvider(ctx, p)
		if s.Log != nil {
			if r.Err != nil {
				s.Log.Printf("oidc sync %s: %v", p.Cfg.Name, r.Err)
			} else {
				s.Log.Printf("oidc sync %s: %d users, %d binding changes", p.Cfg.Name, r.Users, r.Changes)
			}
		}
		out = append(out, r)
	}
	return out
}

func (s *Service) syncProvider(ctx context.Context, p *Provider) (int, int, error) {
	c, err := p.directory(ctx)
	if err != nil {
		return 0, 0, err
	}
	rows, err := s.DB.QueryContext(ctx, "SELECT user_id, directory_id FROM oidc_identities WHERE provider = ?", p.Cfg.Name)
	if err != nil {
		return 0, 0, err
	}
	type ident struct{ uid, dir string }
	var ids []ident
	for rows.Next() {
		var x ident
		if err := rows.Scan(&x.uid, &x.dir); err != nil {
			rows.Close()
			return 0, 0, err
		}
		ids = append(ids, x)
	}
	rows.Close()
	groups := map[string][]string{}
	switch p.Cfg.Sync {
	case "entra":
		maps, err := mappings(ctx, s.DB, p.Cfg.Name)
		if err != nil {
			return 0, 0, err
		}
		members := map[string]map[string]bool{}
		for _, m := range maps {
			if members[m.Group] != nil {
				continue
			}
			if members[m.Group], err = entraMembers(ctx, c, m.Group); err != nil {
				return 0, 0, err
			}
		}
		for _, x := range ids {
			gs := []string{}
			for g, mem := range members {
				if mem[x.dir] {
					gs = append(gs, g)
				}
			}
			sort.Strings(gs)
			groups[x.uid] = gs
		}
	case "keycloak":
		for _, x := range ids {
			gs, err := keycloakGroups(ctx, c, p.Cfg.Issuer, x.dir)
			if err != nil {
				return 0, 0, err
			}
			groups[x.uid] = gs
		}
	}
	n := 0
	for _, x := range ids {
		err := db.Tx(ctx, s.DB, func(tx *sql.Tx) error {
			ch, err := s.recompute(ctx, tx, x.uid, p.Cfg, groups[x.uid], "oidc-sync:"+p.Cfg.Name, "sync")
			if err != nil {
				return err
			}
			n += len(ch)
			_, err = tx.ExecContext(ctx, "UPDATE oidc_identities SET last_sync_at = NOW(6) WHERE user_id = ?", x.uid)
			return err
		})
		if err != nil {
			return len(ids), n, err
		}
	}
	return len(ids), n, nil
}

// DisableStale disables OIDC users unseen for 90 days (8.1) and ends their sessions. Local users (break-glass
// included) are never disabled by this.
func DisableStale(ctx context.Context, d *sql.DB, now time.Time) (int, error) {
	cut := now.Add(-StaleAfter).UTC().Format("2006-01-02 15:04:05.000000")
	rows, err := d.QueryContext(ctx, "SELECT user_id FROM users WHERE kind = 'oidc' AND state = 'active' AND last_seen_at IS NOT NULL AND last_seen_at < ?", cut)
	if err != nil {
		return 0, err
	}
	var uids []string
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err != nil {
			rows.Close()
			return 0, err
		}
		uids = append(uids, u)
	}
	rows.Close()
	for _, u := range uids {
		err := db.Tx(ctx, d, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, "UPDATE users SET state = 'disabled' WHERE user_id = ? AND state = 'active'", u); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, "DELETE FROM sessions WHERE user_id = ?", u); err != nil {
				return err
			}
			return audit.Append(ctx, tx, "oidc-sync", "user.disable", u, map[string]any{"reason": "OIDC user unseen for 90 days"})
		})
		if err != nil {
			return 0, err
		}
	}
	return len(uids), nil
}
