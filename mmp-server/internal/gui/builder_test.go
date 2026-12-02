// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package gui_test

import (
	"bytes"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"mmp/common/draft"
	"mmp/common/signer"
	"mmp/server/internal/signreq"
)

// upload posts a file as a multipart form, as the request page's form does.
func (b *browser) upload(path, field, name string, content []byte) (*http.Response, string) {
	b.w.t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	mw.WriteField("csrf", b.cookie("__Host-mmp_csrf"))
	fw, _ := mw.CreateFormFile(field, name)
	fw.Write(content)
	mw.Close()
	req, _ := http.NewRequest("POST", b.w.srv.URL+path, &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Origin", b.origin)
	resp, err := b.c.Do(req)
	if err != nil {
		b.w.t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(body)
}

// signRequest does what mmp-sign does with a request file (cmd/mmp-sign/request.go), with the fixture's catalog
// key: check each draft, sign it, give a CATALOG the envelope of the item signed before it.
func (w *world) signRequest(raw []byte) []byte {
	w.t.Helper()
	req, err := signreq.Parse(raw)
	if err != nil {
		w.t.Fatal(err)
	}
	drafts, _ := req.Drafts()
	sf := &signreq.Signed{Format: signreq.FormatSigned, RequestID: req.RequestID, InstallationID: req.InstallationID}
	var earlier []signreq.Earlier
	for _, d := range drafts {
		if d.Type == "CATALOG" {
			if missing, err := signreq.Attach(d, earlier); err != nil || len(missing) > 0 {
				w.t.Fatalf("attach: %v %v", err, missing)
			}
		}
		c, err := draft.Check(d, w.f.Installation, []string{w.f.Keys.RootKeyID()})
		if err != nil {
			w.t.Fatal(err)
		}
		if err := c.Sign(signer.Ed25519(w.f.Keys.CatalogKey())); err != nil {
			w.t.Fatal(err)
		}
		env, _ := d.EnvelopeJSON()
		sf.Envelopes = append(sf.Envelopes, env)
		earlier = append(earlier, signreq.Earlier{Digest: c.Digest, Envelope: env})
	}
	return sf.JSON()
}

var (
	draftLoc  = regexp.MustCompile(`^/catalog/drafts/([0-9a-f-]{36})$`)
	xssNeedle = `<img src=x onerror=alert(1)>`
)

// The builder in the browser: a task is written in the form, becomes a signing request after a step-up, is signed
// as mmp-sign signs it, and the signed file is handed back (again with a step-up, which must not lose the file).
// Only authors see it; what the author types is shown as text; an upload that isn't this request's changes nothing.
func TestBuilderFlow(t *testing.T) {
	w := newWorld(t)
	admin := w.user("olle", "both", "admin")
	op := w.user("carol", "login", "operator")
	w.f.DB.Exec("UPDATE devices SET client_version = '0.15.0'") // the envelope ver 2 import guard (N362)
	b, bo := w.signedIn(admin), w.signedIn(op)

	// An operator reads the catalog but has no builder.
	if _, body := bo.get("/catalog"); strings.Contains(body, "New task") || strings.Contains(body, "Drafts and signing requests") || strings.Contains(body, `href="/catalog/requests"`) {
		t.Fatal("an operator is offered the builder")
	}
	for _, p := range []string{"/catalog/requests", "/catalog/drafts/01900000-0000-7000-8000-000000000000"} {
		if resp, _ := bo.get(p); resp.StatusCode != 403 {
			t.Fatalf("operator GET %s: %d", p, resp.StatusCode)
		}
	}
	if resp, _ := bo.post("/catalog/drafts", nil, nil, false); resp.StatusCode != 403 {
		t.Fatalf("operator creates a draft: %d", resp.StatusCode)
	}

	// New task -> the form.
	if _, body := b.get("/catalog"); !strings.Contains(body, "New task") || !strings.Contains(body, `href="/catalog/requests"`) {
		t.Fatal("the admin's catalog page has no builder")
	}
	resp, _ := b.post("/catalog/drafts", nil, nil, false)
	m := draftLoc.FindStringSubmatch(resp.Header.Get("Location"))
	if resp.StatusCode != 303 || m == nil {
		t.Fatalf("new draft: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	id := m[1]
	edit := "/catalog/drafts/" + id
	noInline := func(p, body string) {
		t.Helper()
		if eventAttr.MatchString(body) || styleAttr.MatchString(body) || strings.Contains(strings.ToLower(body), "javascript:") {
			t.Errorf("%s: inline handler, style or javascript: URL", p)
		}
	}
	resp, body := b.get(edit)
	if resp.StatusCode != 200 || !strings.Contains(body, `name="task_id"`) || !strings.Contains(body, "Draft · not signed") {
		t.Fatalf("form: %d\n%s", resp.StatusCode, body)
	}
	noInline(edit, body)

	// What the author types comes back as text, in the form and in the lists.
	form := url.Values{"name": {xssNeedle}, "task_id": {"lab.win.listdir"}, "version": {"1.0.0"}, "description": {xssNeedle},
		"os_windows": {"on"}, "osv_windows": {"10.0.14393"}, "interpreter": {"powershell"}, "body": {"Write-Output '" + xssNeedle + "'\r\n"},
		"risk": {"read-only"}, "run_as": {"unprivileged"}, "network": {"none"}, "reboot": {"never"}, "timeout_s": {"120"}, "output": {"json"},
		"idempotent": {"on"}, "add_to_catalog": {"on"}, "prows": {"1"}, "p0_name": {"path"}, "p0_kind": {"winpath"}, "p0_default": {`C:\`},
		"p0_maxlen": {"200"}, "do": {"save"}}
	resp, body = b.post(edit, form, nil, false)
	if resp.StatusCode != 200 || strings.Contains(body, xssNeedle) || !strings.Contains(body, "&lt;img src=x onerror=alert(1)&gt;") || !strings.Contains(body, "Draft saved.") {
		t.Fatalf("save: %d, escaped %v\n%s", resp.StatusCode, !strings.Contains(body, xssNeedle), body)
	}
	if !strings.Contains(body, "mmp-sign&#39;s own check of the draft passes") && !strings.Contains(body, "own check of the draft passes") {
		t.Fatalf("the checks box doesn't say the draft is fine:\n%s", body)
	}
	for _, p := range []string{"/catalog", "/catalog/requests"} {
		if _, body := b.get(p); strings.Contains(body, xssNeedle) || !strings.Contains(body, edit) {
			t.Fatalf("%s: the draft isn't listed, or its name isn't escaped", p)
		}
	}

	// "Add a parameter" adds a row; a row without a name is a problem that keeps the request away.
	form.Set("add_param", "1")
	if _, body = b.post(edit, form, nil, false); !strings.Contains(body, `name="p1_name"`) {
		t.Fatal("no second parameter row")
	}
	form.Del("add_param")
	form.Set("prows", "2")
	form.Set("p1_kind", "text")
	form.Set("do", "request")
	if resp, body = b.post(edit, form, nil, false); resp.StatusCode != 200 || !strings.Contains(body, "Parameter 2 has no name") {
		t.Fatalf("a nameless parameter: %d\n%s", resp.StatusCode, body)
	}
	form.Set("p1_remove", "1")
	form.Set("name", "List a folder (Windows)")
	resp, _ = b.post(edit, form, nil, false)
	if resp.StatusCode != 303 || resp.Header.Get("Location") != edit+"/confirm" {
		t.Fatalf("save and continue: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp, body = b.get(edit + "/confirm")
	if resp.StatusCode != 200 || !strings.Contains(body, "Write-Output") || !strings.Contains(body, "2. CATALOG 2") || !strings.Contains(body, "a Windows path") {
		t.Fatalf("summary: %d\n%s", resp.StatusCode, body)
	}
	noInline(edit+"/confirm", body)

	// Creating the request needs a step-up; the refused click is kept and finished after it.
	state := func() (st string) {
		w.f.DB.QueryRow("SELECT state FROM builder_drafts WHERE draft_id = ?", id).Scan(&st)
		return
	}
	stale := func() { w.f.DB.Exec("UPDATE sessions SET auth_at = auth_at - 600 WHERE user_id = ?", admin.id) }
	stale()
	resp, body = b.post(edit+"/request", nil, nil, false)
	pm := resumeLink.FindStringSubmatch(body)
	if resp.StatusCode != 403 || pm == nil || state() != "draft" {
		t.Fatalf("request with a stale sign-in: %d, pending %v, state %s", resp.StatusCode, pm, state())
	}
	if c := b.stepUp(admin); c != 200 {
		t.Fatalf("step-up: %d", c)
	}
	if _, body = b.get("/resume/" + pm[1]); !strings.Contains(body, "Create the signing request for List a folder (Windows) 1.0.0.") {
		t.Fatalf("resume page:\n%s", body)
	}
	reqPage := "/catalog/requests/" + id
	if resp, _ = b.post("/resume/"+pm[1], nil, nil, false); resp.StatusCode != 303 || !strings.HasPrefix(resp.Header.Get("Location"), reqPage) || state() != "requested" {
		t.Fatalf("resume: %d %q, state %s", resp.StatusCode, resp.Header.Get("Location"), state())
	}
	// The draft's pages now lead to the request; the form can't change it any more.
	if resp, _ = b.get(edit); resp.StatusCode != 303 || resp.Header.Get("Location") != reqPage {
		t.Fatalf("the draft page of a requested draft: %d", resp.StatusCode)
	}
	form.Set("name", "Changed after the request")
	b.post(edit, form, nil, false)
	var name string
	w.f.DB.QueryRow("SELECT name FROM builder_drafts WHERE draft_id = ?", id).Scan(&name)
	if name != "List a folder (Windows)" {
		t.Fatalf("a requested draft was edited: %q", name)
	}

	resp, body = b.get(reqPage)
	if resp.StatusCode != 200 || !strings.Contains(body, `href="`+reqPage+`/file"`) || !strings.Contains(body, "mmp-sign sign --key KEY lab.win.listdir-1.0.0.mmpreq") ||
		!strings.Contains(body, "Type yes to sign the task:") {
		t.Fatalf("request page: %d\n%s", resp.StatusCode, body)
	}
	noInline(reqPage, body)
	if _, body = b.get("/"); !regexp.MustCompile(`Signing requests <span class="cnt">1</span>`).MatchString(body) {
		t.Fatal("the sidebar doesn't count the open request")
	}
	resp, file := b.get(reqPage + "/file")
	if resp.StatusCode != 200 || !strings.Contains(resp.Header.Get("Content-Disposition"), `filename="lab.win.listdir-1.0.0.mmpreq"`) || !signreq.IsRequest([]byte(file)) {
		t.Fatalf("request file: %d %q", resp.StatusCode, resp.Header.Get("Content-Disposition"))
	}
	if resp, _ = bo.get(reqPage + "/file"); resp.StatusCode != 403 {
		t.Fatalf("an operator downloads the request: %d", resp.StatusCode)
	}

	signed := w.signRequest([]byte(file))
	imported := func() (n int) {
		w.f.DB.QueryRow("SELECT COUNT(*) FROM catalog_items WHERE item_id = 'lab.win.listdir'").Scan(&n)
		return
	}
	// Not this request's file: refused, nothing imported. An operator can't upload at all.
	if resp, body = b.upload(reqPage+"/upload", "signed", "x.mmpsigned", []byte(file)); resp.StatusCode != 409 || !strings.Contains(body, "the request file itself") || imported() != 0 {
		t.Fatalf("uploading the request file: %d, imported %d\n%s", resp.StatusCode, imported(), body)
	}
	if resp, _ = bo.upload(reqPage+"/upload", "signed", "x.mmpsigned", signed); resp.StatusCode != 403 || imported() != 0 {
		t.Fatalf("operator upload: %d", resp.StatusCode)
	}

	// The upload needs a step-up too, and the file survives it.
	stale()
	resp, body = b.upload(reqPage+"/upload", "signed", "lab.win.listdir-1.0.0.mmpsigned", signed)
	pm = resumeLink.FindStringSubmatch(body)
	if resp.StatusCode != 403 || pm == nil || imported() != 0 {
		t.Fatalf("upload with a stale sign-in: %d, pending %v, imported %d", resp.StatusCode, pm, imported())
	}
	if c := b.stepUp(admin); c != 200 {
		t.Fatalf("step-up: %d", c)
	}
	if _, body = b.get("/resume/" + pm[1]); !strings.Contains(body, "Import the signed file you chose for List a folder (Windows) 1.0.0.") {
		t.Fatalf("resume page of the upload:\n%s", body)
	}
	resp, _ = b.post("/resume/"+pm[1], nil, nil, false)
	loc, _ := url.QueryUnescape(resp.Header.Get("Location"))
	if resp.StatusCode != 303 || !strings.Contains(loc, "Imported TASK") || !strings.Contains(loc, "Imported CATALOG 2") || state() != "imported" {
		t.Fatalf("upload after the step-up: %d %q, state %s", resp.StatusCode, loc, state())
	}
	var active int
	w.f.DB.QueryRow(`SELECT COUNT(*) FROM catalog_active a JOIN catalog_items i ON i.digest = a.digest WHERE i.item_id = 'lab.win.listdir'
		AND a.generation = (SELECT MAX(generation) FROM catalog_active)`).Scan(&active)
	if active != 1 {
		t.Fatal("the task is not active after the upload")
	}
	if _, body = b.get(reqPage); !strings.Contains(body, "Done.") || strings.Contains(body, `enctype="multipart/form-data"`) {
		t.Fatalf("the page of an imported request:\n%s", body)
	}
	if _, body = b.get("/jobs/new"); !strings.Contains(body, "List a folder (Windows)") {
		t.Fatal("the new task isn't offered on the New job form")
	}
	var audited int
	w.f.DB.QueryRow("SELECT COUNT(*) FROM audit_log WHERE action IN ('builder.draft', 'builder.request', 'builder.upload', 'import') AND actor = ?",
		"user:"+admin.id).Scan(&audited)
	if audited != 5 { // draft, request, upload, and the import of the TASK and of the CATALOG
		t.Fatalf("%d audited builder actions, want 5", audited)
	}

	// The task's page offers a new version to an author, and nothing to an operator.
	var dg string
	w.f.DB.QueryRow("SELECT digest FROM catalog_items WHERE item_id = 'lab.win.listdir'").Scan(&dg)
	if _, body = b.get("/catalog/" + dg); !strings.Contains(body, "New version from this") || strings.Contains(body, "Add to the catalog") {
		t.Fatalf("the task page for an author:\n%s", body)
	}
	if _, body = bo.get("/catalog/" + dg); strings.Contains(body, "New version from this") {
		t.Fatal("an operator is offered a new version")
	}
	resp, _ = b.post("/catalog/drafts", url.Values{"from": {dg}}, nil, false)
	if m = draftLoc.FindStringSubmatch(resp.Header.Get("Location")); m == nil {
		t.Fatalf("new version: %d", resp.StatusCode)
	}
	if _, body = b.get("/catalog/drafts/" + m[1]); !strings.Contains(body, `value="1.0.1"`) || !strings.Contains(body, "Version 1.0.0 leaves the catalog") {
		t.Fatalf("the copy's form:\n%s", body)
	}
	// Discard hides it.
	if resp, _ = b.post("/catalog/drafts/"+m[1]+"/discard", nil, nil, false); resp.StatusCode != 303 {
		t.Fatalf("discard: %d", resp.StatusCode)
	}
	if resp, _ = b.get("/catalog/drafts/" + m[1]); resp.StatusCode != 404 {
		t.Fatalf("a discarded draft: %d", resp.StatusCode)
	}
}

// The builder's POSTs take the CSRF check like every other form.
func TestBuilderCSRF(t *testing.T) {
	w := newWorld(t)
	admin := w.user("olle", "both", "admin")
	b := w.signedIn(admin)
	if resp, _ := b.post("/catalog/drafts", nil, nil, true); resp.StatusCode != 403 {
		t.Fatalf("new draft without the CSRF token: %d", resp.StatusCode)
	}
	b.origin = "https://evil.example"
	if resp, _ := b.post("/catalog/drafts", nil, nil, false); resp.StatusCode != 403 {
		t.Fatalf("new draft from another origin: %d", resp.StatusCode)
	}
	var n int
	w.f.DB.QueryRow("SELECT COUNT(*) FROM builder_drafts").Scan(&n)
	if n != 0 {
		t.Fatalf("%d drafts created", n)
	}
}
