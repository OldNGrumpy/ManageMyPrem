// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package gui

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"mmp/common/payload"
	"mmp/server/internal/devlist"
	"mmp/server/internal/jobs"
)

// "Run again": /jobs/new?again=<job id> and ?again_batch=<batch id> fill the New job form from a job or batch that
// has ended. Nothing is created here: the user reviews the form and submits it, so the new job is approved and
// audited like any other. The start time, the validity and the standing approval are not carried over.

// againForm is what a "run again" link puts into the New job form.
type againForm struct {
	Name, Href string // what it was filled from, for the note at the top
	Task       string // digest of the task to select ("" = none)
	Params     string
	Label      string
	Outside    bool
	Ticked     map[string]bool
	Notes      []string
}

// againSource is a stored job or batch as far as the form needs it.
type againSource struct {
	name, href string
	taskDigest string
	devices    []string
	paramsJSON string
	label      string
	outside    bool
}

// jobAgain reads the form of a job; ok is false for an ID that is no job.
func (s *Server) jobAgain(ctx context.Context, id string) (src againSource, ok bool) {
	js := s.jobRows(ctx, "WHERE j.job_id = ?", []any{id}, 1)
	if len(js) == 0 {
		return src, false
	}
	var params, label sql.NullString
	var digest string
	var outside bool
	if s.DB.QueryRowContext(ctx, "SELECT params, label, outside_window, task_digest FROM jobs WHERE job_id = ?", id).Scan(&params, &label, &outside, &digest) != nil {
		return src, false
	}
	return againSource{name: "job " + js[0].Title, href: "/jobs/" + js[0].ID, taskDigest: digest,
		devices: []string{js[0].Device}, paramsJSON: params.String, label: label.String, outside: outside}, true
}

// batchAgain reads the form of a batch: its task, label and window option, the devices of its jobs and the parameters
// of its first job (the parameters are one hash for the whole batch).
func (s *Server) batchAgain(ctx context.Context, id string) (src againSource, ok bool) {
	var digest string
	var label sql.NullString
	var outside bool
	if s.DB.QueryRowContext(ctx, "SELECT task_digest, label, outside_window FROM batches WHERE batch_id = ?", id).Scan(&digest, &label, &outside) != nil {
		return src, false
	}
	src = againSource{href: "/batches/" + id, taskDigest: digest, label: label.String, outside: outside}
	src.name = "batch " + s.taskName(ctx, digest).Name
	if label.String != "" {
		src.name = "batch " + label.String
	}
	rows, err := s.DB.QueryContext(ctx, "SELECT device_id, params FROM jobs WHERE batch_id = ? ORDER BY created_at, job_id", id)
	if err != nil {
		return src, true
	}
	defer rows.Close()
	for rows.Next() {
		var d string
		var p sql.NullString
		if rows.Scan(&d, &p) != nil {
			continue
		}
		if len(src.devices) == 0 {
			src.paramsJSON = p.String
		}
		src.devices = append(src.devices, d)
	}
	return src, true
}

// againFill turns a stored job or batch into the form: the task (the exact version when it is still active, else the
// only active version of the same task ID), the devices that are still active, and the parameters in the params
// box's own format. Whatever can't be carried over is said in Notes.
func (s *Server) againFill(ctx context.Context, src againSource, tasks []taskOpt, devs []devlist.Device) *againForm {
	f := &againForm{Name: src.name, Href: src.href, Label: src.label, Outside: src.outside, Ticked: map[string]bool{}}
	t := s.taskName(ctx, src.taskDigest)
	ran := strings.TrimSpace(t.ID + " " + t.Version)
	var same []taskOpt
	for _, o := range tasks {
		if o.Digest == src.taskDigest {
			f.Task = o.Digest
		}
		if o.ID == t.ID {
			same = append(same, o)
		}
	}
	switch {
	case f.Task != "":
	case len(same) == 1:
		f.Task = same[0].Digest
		f.Notes = append(f.Notes, fmt.Sprintf("The job ran version %s; the form has the active version %s. Check the parameters.", t.Version, same[0].Version))
	case len(same) > 1:
		var vs []string
		for _, o := range same {
			vs = append(vs, o.Version)
		}
		f.Notes = append(f.Notes, fmt.Sprintf("The job ran %s, which is no longer active; the catalog has %d active versions of %s (%s). No task is selected: choose one.",
			ran, len(same), t.ID, strings.Join(vs, ", ")))
	default:
		f.Notes = append(f.Notes, fmt.Sprintf("The job ran %s, which isn't in the active catalog any more, and no other version of it is active. No task is selected: choose one.", ran))
	}

	active := map[string]bool{}
	for _, d := range devs {
		active[d.DeviceID] = true
	}
	n := s.names(ctx)
	var gone []string
	for _, id := range src.devices {
		if active[id] {
			f.Ticked[id] = true
			continue
		}
		h := n.host(id)
		if h == "" {
			h = shortID(id)
		}
		gone = append(gone, h)
	}
	sort.Strings(gone)
	switch {
	case len(gone) == 1:
		f.Notes = append(f.Notes, fmt.Sprintf("The device %s isn't active any more, so it isn't ticked.", gone[0]))
	case len(gone) > 1:
		f.Notes = append(f.Notes, fmt.Sprintf("These devices aren't active any more, so they aren't ticked: %s.", strings.Join(gone, ", ")))
	}

	if strings.TrimSpace(src.paramsJSON) == "" || strings.TrimSpace(src.paramsJSON) == "{}" || strings.TrimSpace(src.paramsJSON) == "null" {
		return f
	}
	if f.Task == "" {
		f.Notes = append(f.Notes, "The parameters weren't filled in because no task is selected; the old ones are on the job page.")
		return f
	}
	tk, err := s.taskOf(ctx, f.Task)
	if err != nil {
		f.Notes = append(f.Notes, "The parameters weren't filled in: "+err.Error()+".")
		return f
	}
	text, bad := paramLines(tk.Params, src.paramsJSON)
	f.Params = text
	for _, b := range bad {
		f.Notes = append(f.Notes, fmt.Sprintf("The parameter %q couldn't be written as name=value without changing it (%s), so it was left out. Set it by hand if the job needs it; the old value is on the job page.", b.name, b.why))
	}
	return f
}

type badParam struct{ name, why string }

// paramLines writes stored parameters as the lines of the params box: name=value, sorted by name, the values the way
// jobs.ParseParams reads them (int and bool as text, a string_list comma-separated, a string as it is). A line is kept
// only when parsing it with the task's specs gives back exactly the stored value; the others are returned in bad.
func paramLines(specs map[string]payload.ParamSpec, stored string) (string, []badParam) {
	dec := json.NewDecoder(strings.NewReader(stored))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return "", []badParam{{"(all)", "the stored parameters aren't readable"}}
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var lines []string
	var bad []badParam
	for _, k := range keys {
		v := m[k]
		if _, ok := specs[k]; !ok {
			bad = append(bad, badParam{k, "the selected task version has no such parameter"})
			continue
		}
		var text string
		switch x := v.(type) {
		case string:
			text = x
		case json.Number:
			text = x.String()
		case bool:
			text = strconv.FormatBool(x)
		case []any:
			items := make([]string, len(x))
			okList := true
			for i, e := range x {
				if str, ok := e.(string); ok {
					items[i] = str
				} else {
					okList = false
				}
			}
			if !okList {
				bad = append(bad, badParam{k, "a list that isn't of text"})
				continue
			}
			text = strings.Join(items, ",")
		default:
			bad = append(bad, badParam{k, "a value of a kind the box can't write"})
			continue
		}
		line := k + "=" + text
		if why := roundTrip(specs, k, v, line); why != "" {
			bad = append(bad, badParam{k, why})
			continue
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n"), bad
}

// roundTrip reads a line back the way jobCreate does and says why it doesn't give the stored value ("" = it does).
func roundTrip(specs map[string]payload.ParamSpec, k string, want any, line string) string {
	for _, r := range line {
		if unicode.IsControl(r) && r != '\t' {
			return "it contains a line break or control character"
		}
	}
	got, err := jobs.ParseParams(specs, params(line))
	if err != nil || len(got) != 1 {
		return "the box can't express it"
	}
	a, _ := json.Marshal(got[k])
	b, _ := json.Marshal(want)
	if !bytes.Equal(a, b) {
		return "it would come back as a different value or type"
	}
	return ""
}
