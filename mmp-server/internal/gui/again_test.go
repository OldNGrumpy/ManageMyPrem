// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package gui_test

import (
	"encoding/json"
	"html"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"mmp/common/payload"
	"mmp/server/internal/fixture"
	"mmp/server/internal/jobs"
)

// paramTask is a task with one parameter of each kind the params box has to write.
func paramTask() payload.Task {
	t := fixture.Script("lab.params", "true\n", "text")
	n := func(v int64) *int64 { return &v }
	t.Params = map[string]payload.ParamSpec{"count": {Type: "int", Min: n(-100), Max: n(100)}, "dry": {Type: "bool"}, "path": {Type: "string", MaxLen: n(300)},
		"hosts": {Type: "string_list", Items: &payload.ItemsSpec{Type: "string", MaxLen: 300}, MaxItems: n(10)}, "note": {Type: "string", MaxLen: n(300)}}
	return t
}

type againWorld struct {
	*world
	b    *browser
	task string
}

func newAgainWorld(t *testing.T) *againWorld {
	w := newWorld(t, paramTask())
	return &againWorld{world: w, b: w.signedIn(w.user("olle", "both", "admin")), task: w.f.Tasks["lab.params"]}
}

// ended creates a job with the given parameters and label and puts it in state.
func (a *againWorld) ended(state, label string, outside bool, p map[string]any) string {
	a.t.Helper()
	id, _, err := a.f.Creator.Create(a.ctx, jobs.Request{DeviceID: a.f.DeviceID, TaskDigest: a.task, CreatedBy: "test", Params: p, Label: label, OutsideWindow: outside})
	if err != nil {
		a.t.Fatal(err)
	}
	if state != "" {
		if _, err := a.admin().Exec("UPDATE jobs SET state = ? WHERE job_id = ?", state, id); err != nil {
			a.t.Fatal(err)
		}
	}
	return id
}

var (
	reSelected = regexp.MustCompile(`<option value="([0-9a-z:]*)" selected`)
	reParams   = regexp.MustCompile(`(?s)<textarea id="params" name="params"[^>]*>(.*?)</textarea>`)
	reLabel    = regexp.MustCompile(`id="label"[^>]*? value="([^"]*)"`)
	reTicked   = regexp.MustCompile(`name="device" value="([0-9a-f-]+)" checked`)
)

// form is what the New job form of a page body would submit.
type form struct {
	task, params, label string
	devices             []string
	outside             bool
}

func readForm(body string) form {
	var f form
	if m := reSelected.FindStringSubmatch(body); m != nil {
		f.task = m[1]
	}
	if m := reParams.FindStringSubmatch(body); m != nil {
		f.params = html.UnescapeString(m[1])
	}
	if m := reLabel.FindStringSubmatch(body); m != nil {
		f.label = html.UnescapeString(m[1])
	}
	for _, m := range reTicked.FindAllStringSubmatch(body, -1) {
		f.devices = append(f.devices, m[1])
	}
	f.outside = strings.Contains(body, `name="outside_window" checked`)
	return f
}

func (f form) values() url.Values {
	v := url.Values{"task": {f.task}, "params": {f.params}, "label": {f.label}, "device": f.devices, "validity": {"3600"}}
	if f.outside {
		v.Set("outside_window", "on")
	}
	return v
}

type stored struct {
	Task, Device, Label string
	Params              map[string]any
	Outside             bool
}

func (a *againWorld) stored(id string) (s stored) {
	a.t.Helper()
	var p, label *string
	if err := a.f.DB.QueryRow("SELECT task_digest, device_id, params, label, outside_window FROM jobs WHERE job_id = ?", id).Scan(&s.Task, &s.Device, &p, &label, &s.Outside); err != nil {
		a.t.Fatal(err)
	}
	if p != nil {
		json.Unmarshal([]byte(*p), &s.Params)
	}
	if label != nil {
		s.Label = *label
	}
	return s
}

func jobID(t *testing.T, loc string) string {
	t.Helper()
	m := regexp.MustCompile(`^/jobs/([0-9a-f-]{36})`).FindStringSubmatch(loc)
	if m == nil {
		t.Fatalf("no job in redirect %q", loc)
	}
	return m[1]
}

// The button is on the page of a job that has ended, in every terminal state, and on no other; a user without the run
// permission opens neither the page nor the prefilled form.
func TestRunAgainButton(t *testing.T) {
	a := newAgainWorld(t)
	for state, want := range map[string]bool{"finished": true, "failed": true, "cancelled": true, "expired": true, "refused": true, "lost": true, "interrupted": true,
		"rejected": true, "lapsed": true, "unknown": true, "ready": false, "delivered": false, "queued": false, "cancel_pending": false, "awaiting_approval": false} {
		id := a.ended(state, "", false, nil)
		_, body := a.b.get("/jobs/" + id)
		if got := strings.Contains(body, `href="/jobs/new?again=`+id+`">Run again…</a>`); got != want {
			t.Errorf("state %s: button %v, want %v", state, got, want)
		}
	}
	id := a.ended("finished", "", false, nil)
	nobody := a.signedIn(a.user("ann", "login"))
	for _, p := range []string{"/jobs/" + id, "/jobs/new?again=" + id} {
		resp, body := nobody.get(p)
		if resp.StatusCode != 403 || strings.Contains(body, "Run again") || strings.Contains(body, a.f.DeviceID) {
			t.Errorf("no roles, %s: %d", p, resp.StatusCode)
		}
	}
	if resp, _ := a.browser().get("/jobs/new?again=" + id); resp.StatusCode == 200 {
		t.Error("the prefilled form opens without a sign-in")
	}
}

// The prefilled form of a finished job has its task, device, label, window option and parameters; the start time and
// the standing approval are empty. Submitting it creates a job with the same task digest, device and parameters.
func TestRunAgainPrefillAndSubmit(t *testing.T) {
	a := newAgainWorld(t)
	params := map[string]any{"count": 3, "dry": true, "path": "a=b c", "hosts": []string{"x", "y z"}, "note": ""}
	old := a.ended("finished", "Check the thing", true, params)
	_, body := a.b.get("/jobs/new?again=" + old)
	f := readForm(body)
	if f.task != a.task || len(f.devices) != 1 || f.devices[0] != a.f.DeviceID || f.label != "Check the thing" || !f.outside {
		t.Fatalf("form %+v\n%s", f, body)
	}
	want := "count=3\ndry=true\nhosts=x,y z\nnote=\npath=a=b c"
	if f.params != want {
		t.Fatalf("params %q, want %q", f.params, want)
	}
	for _, s := range []string{`Filled in from <a href="/jobs/` + old + `">job Check the thing</a>`, `id="nb" type="datetime-local" name="not_before" data-utc-field`} {
		if !strings.Contains(body, s) {
			t.Errorf("form lacks %q", s)
		}
	}
	// Only the task option is selected: no start time, the first (default) validity, no standing approval.
	if strings.Contains(body, `name="not_before" value=`) || strings.Count(body, " selected") != 1 {
		t.Error("start time, validity or standing approval carried over")
	}
	resp, _ := a.b.post("/jobs/new", f.values(), nil, false)
	if resp.StatusCode != 303 {
		t.Fatalf("submit: %d", resp.StatusCode)
	}
	nj := jobID(t, resp.Header.Get("Location"))
	if nj == old {
		t.Fatal("the same job")
	}
	o, n := a.stored(old), a.stored(nj)
	if !reflect.DeepEqual(o, n) {
		t.Fatalf("new job %+v differs from the old one %+v", n, o)
	}
	// The job is the server's proposal like any other: it was created by the submit, in the usual state, by the user.
	var by, state string
	a.f.DB.QueryRow("SELECT created_by, state FROM jobs WHERE job_id = ?", nj).Scan(&by, &state)
	if !strings.HasPrefix(by, "user:") || state == "finished" {
		t.Errorf("new job: created by %q, state %q", by, state)
	}
	// The "will be listed as" text is the label; the script reads the filled fields, so the field values are what counts.
	if !strings.Contains(body, `value="Check the thing"`) || !strings.Contains(body, `data-name="lab.params"`) {
		t.Error("label or task name missing for the preview script")
	}
}

// Values that the params box can't write without changing them are left out and named on the form.
func TestRunAgainParamsRoundTrip(t *testing.T) {
	a := newAgainWorld(t)
	old := a.ended("failed", "", false, map[string]any{"count": 7, "dry": false, "path": "ok", "hosts": []string{"a,b", "c"}, "note": "two\nlines"})
	_, body := a.b.get("/jobs/new?again=" + old)
	f := readForm(body)
	if f.params != "count=7\ndry=false\npath=ok" {
		t.Errorf("params %q", f.params)
	}
	for _, s := range []string{`The parameter &#34;hosts&#34; couldn&#39;t be written as name=value without changing it`, `The parameter &#34;note&#34; couldn&#39;t be written`} {
		if !strings.Contains(body, s) {
			t.Errorf("no note %q\n%s", s, body)
		}
	}
	// Whatever is written comes back as the stored value, also when it ends in a space (trimmed by the box) or is empty.
	for _, p := range []map[string]any{{"note": "x "}, {"note": " x"}, {"hosts": []string{}}, {"hosts": []string{""}}, {"count": -5}, {"path": "a=b=c"}} {
		id := a.ended("finished", "", false, p)
		_, body := a.b.get("/jobs/new?again=" + id)
		f := readForm(body)
		resp, _ := a.b.post("/jobs/new", f.values(), nil, false)
		if resp.StatusCode != 303 {
			t.Errorf("params %v: submit %d", p, resp.StatusCode)
			continue
		}
		noted := strings.Contains(body, "couldn&#39;t be written")
		o, n := a.stored(id), a.stored(jobID(t, resp.Header.Get("Location")))
		switch {
		case noted && len(n.Params) != 0:
			t.Errorf("params %v: noted as not expressible but written: %v", p, n.Params)
		case !noted && !reflect.DeepEqual(o.Params, n.Params):
			t.Errorf("params %v came back as %v, without a note", o.Params, n.Params)
		}
	}
}

// Parameter values and labels come from stored jobs and users: they are text on the form, in no attribute but value.
func TestRunAgainHostile(t *testing.T) {
	a := newAgainWorld(t)
	evil := `"><img src=x onerror=alert(1)><script>alert(1)</script>`
	id := a.ended("finished", `<b>x</b>" onfocus="alert(1)`+evil, false, map[string]any{"path": evil, "hosts": []string{evil}, "note": "</textarea><script>alert(2)</script>"})
	_, body := a.b.get("/jobs/new?again=" + id)
	for _, raw := range []string{`<img src=x`, `<script>alert`, `</textarea><script`, `<b>x</b>`, `onfocus="alert`} {
		if strings.Contains(body, raw) {
			t.Errorf("unescaped %q", raw)
		}
	}
	// The label is in a value attribute, escaped; the page checks look at the markup around it.
	if markup := regexp.MustCompile(`value="[^"]*"`).ReplaceAllString(body, `value=""`); eventAttr.MatchString(markup) || styleAttr.MatchString(markup) {
		t.Error("inline handler or style")
	}
	f := readForm(body)
	if !strings.Contains(f.params, "path="+evil) || f.label != `<b>x</b>" onfocus="alert(1)`+evil {
		t.Errorf("the values don't survive escaping: %q %q", f.params, f.label)
	}
	// The same on the page that links to the form, and on the batch page.
	_, jb := a.b.get("/jobs/" + id)
	if strings.Contains(jb, `<img src=x`) {
		t.Error("job page")
	}
}

// A task version the GUI builder replaced: the only active version of the same ID is selected with a note; none
// active, or several, selects nothing and says why; an inactive device isn't ticked.
func TestRunAgainReplacedTaskAndDevice(t *testing.T) {
	a := newAgainWorld(t)
	old := a.ended("finished", "", false, map[string]any{"count": 1, "path": "p"})
	v2 := paramTask()
	v2.Version = "2.0.0"
	v3 := paramTask()
	v3.Version = "3.0.0"
	var d2 string
	imported := map[string]bool{}
	imp := func(gen int64, drop string, extra ...payload.Task) {
		var active []string
		for id, d := range a.f.Tasks {
			if id != drop {
				active = append(active, d)
			}
		}
		var raw [][]byte
		for _, tk := range extra {
			env, d, err := a.f.Keys.Task(tk)
			if err != nil {
				t.Fatal(err)
			}
			if !imported[d] {
				raw = append(raw, env)
				imported[d] = true
			}
			active = append(active, d)
			if tk.Version == "2.0.0" {
				d2 = d
			}
		}
		cat, err := a.f.Keys.Catalog(gen, time.Now().Unix(), active)
		if err != nil {
			t.Fatal(err)
		}
		a.f.Import(t, append(raw, cat)...)
	}
	// Version 1 replaced by 2.
	imp(2, "lab.params", v2)
	_, body := a.b.get("/jobs/new?again=" + old)
	f := readForm(body)
	if f.task != d2 || f.params != "count=1\npath=p" || !strings.Contains(body, "The job ran version 1.0.0; the form has the active version 2.0.0.") {
		t.Fatalf("replaced version: %+v\n%s", f, body)
	}
	// Two active versions of it: ask.
	imp(3, "lab.params", v2, v3)
	_, body = a.b.get("/jobs/new?again=" + old)
	f = readForm(body)
	if f.task != "" || f.params != "" || !strings.Contains(body, "2 active versions of lab.params (2.0.0, 3.0.0)") || !strings.Contains(body, `<option value="" selected disabled`) ||
		!strings.Contains(body, "No task is selected") || !strings.Contains(body, "parameters weren&#39;t filled in") {
		t.Fatalf("two versions: %+v\n%s", f, body)
	}
	// Not in the catalog at all.
	imp(4, "lab.params")
	_, body = a.b.get("/jobs/new?again=" + old)
	if f = readForm(body); f.task != "" || !strings.Contains(body, "isn&#39;t in the active catalog any more, and no other version of it is active") {
		t.Fatalf("no version: %+v\n%s", f, body)
	}
	// An inactive device is named and not ticked.
	a.admin().Exec("UPDATE devices SET hostname_reported = 'ubuntu-host' WHERE device_id = ?", a.f.DeviceID)
	a.admin().Exec("UPDATE devices SET state = 'retired' WHERE device_id = ?", a.f.DeviceID)
	_, body = a.b.get("/jobs/new?again=" + old)
	if f = readForm(body); len(f.devices) != 0 || !strings.Contains(body, "The device ubuntu-host isn&#39;t active any more, so it isn&#39;t ticked.") {
		t.Fatalf("inactive device: %+v\n%s", f, body)
	}
}

// An unknown or malformed ID gives the normal form with a plain note.
func TestRunAgainUnknownID(t *testing.T) {
	a := newAgainWorld(t)
	for _, id := range []string{"00000000-0000-0000-0000-000000000000", "nonsense", "'; DROP TABLE jobs; --", "<script>alert(1)</script>", "%00", strings.Repeat("a", 500)} {
		resp, body := a.b.get("/jobs/new?again=" + url.QueryEscape(id))
		if resp.StatusCode != 200 || !strings.Contains(body, "There is no job or batch with that ID, so this is the empty form.") || strings.Contains(body, "<script>alert") ||
			!strings.Contains(body, `<form id="job-form"`) || len(readForm(body).devices) != 0 {
			t.Errorf("again=%q: %d", id, resp.StatusCode)
		}
		if resp, _ = a.b.get("/jobs/new?again_batch=" + url.QueryEscape(id)); resp.StatusCode != 200 {
			t.Errorf("again_batch=%q: %d", id, resp.StatusCode)
		}
	}
}

// The batch page offers the button when every job has ended; the form has the batch's task, parameters and label and
// ticks the devices that are still active, naming the others.
func TestRunAgainBatch(t *testing.T) {
	a := newAgainWorld(t)
	d2, _ := a.f.AddDevice(t, "WIN11-HOST", "ubuntu")
	d3, _ := a.f.AddDevice(t, "WS2025-HOST", "ubuntu")
	bt, err := a.f.Creator.CreateBatch(a.ctx, jobs.BatchRequest{Request: jobs.Request{TaskDigest: a.task, CreatedBy: "test", Label: "Batch label",
		Params: map[string]any{"count": 2, "dry": true}, OutsideWindow: true}, DeviceIDs: []string{a.f.DeviceID, d2, d3}})
	if err != nil {
		t.Fatal(err)
	}
	btn := `href="/jobs/new?again_batch=` + bt.ID + `">Run again…</a>`
	if _, body := a.b.get("/batches/" + bt.ID); strings.Contains(body, btn) {
		t.Error("button on a batch whose jobs haven't ended")
	}
	a.admin().Exec("UPDATE jobs SET state = 'finished' WHERE batch_id = ? AND device_id <> ?", bt.ID, d3)
	if _, body := a.b.get("/batches/" + bt.ID); strings.Contains(body, btn) {
		t.Error("button while one job is still open")
	}
	a.admin().Exec("UPDATE jobs SET state = 'failed' WHERE batch_id = ?", bt.ID)
	if _, body := a.b.get("/batches/" + bt.ID); !strings.Contains(body, btn) {
		t.Fatal("no button on a batch whose jobs have all ended")
	}
	a.admin().Exec("UPDATE devices SET hostname_reported = 'ubuntu-host' WHERE device_id = ?", a.f.DeviceID)
	a.admin().Exec("UPDATE devices SET state = 'retired' WHERE device_id = ?", d3)
	_, body := a.b.get("/jobs/new?again_batch=" + bt.ID)
	f := readForm(body)
	if f.task != a.task || f.label != "Batch label" || !f.outside || f.params != "count=2\ndry=true" || len(f.devices) != 2 || !strings.Contains(strings.Join(f.devices, " "), d2) ||
		!strings.Contains(body, "The device WS2025-HOST isn&#39;t active any more, so it isn&#39;t ticked.") || !strings.Contains(body, `<a href="/batches/`+bt.ID+`">batch Batch label</a>`) {
		t.Fatalf("batch form %+v\n%s", f, body)
	}
	resp, _ := a.b.post("/jobs/new", f.values(), nil, false)
	if resp.StatusCode != 303 || !strings.HasPrefix(resp.Header.Get("Location"), "/batches/") {
		t.Fatalf("submit: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
}
