// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package ipc

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"testing"

	"mmp/common/payload"
)

func TestFrames(t *testing.T) {
	var buf bytes.Buffer
	env := json.RawMessage(`{"type":"JOB","ver":1}`)
	if err := WriteFrame(&buf, Request{ID: 7, Op: OpSubmitJob, Body: mustJSON(SubmitJobReq{Job: env, Approvals: []json.RawMessage{}})}); err != nil {
		t.Fatal(err)
	}
	var req Request
	if err := ReadFrame(&buf, &req); err != nil || req.ID != 7 || req.Op != OpSubmitJob {
		t.Fatal(err, req)
	}
	var body SubmitJobReq
	if err := json.Unmarshal(req.Body, &body); err != nil || string(body.Job) != `{"type":"JOB","ver":1}` {
		t.Fatal(err, string(body.Job))
	}

	// Oversized length is refused before reading the body.
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], MaxFrame+1)
	if err := ReadFrame(bytes.NewReader(hdr[:]), &req); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatal(err)
	}
	// Strict parse: duplicate members and unknown members are refused.
	for _, bad := range []string{`{"id":1,"id":2,"op":"x","body":{}}`, `{"id":1,"op":"x","body":{},"extra":1}`, `{"id":1.5,"op":"x","body":{}}`} {
		var b bytes.Buffer
		binary.BigEndian.PutUint32(hdr[:], uint32(len(bad)))
		b.Write(hdr[:])
		b.WriteString(bad)
		if err := ReadFrame(&b, &req); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestVersionsShape(t *testing.T) {
	b := mustJSON(VersionsResp{Held: payload.Held{Policy: 2}, ServerTLSCAs: []payload.TLSCA{}})
	want := `{"policy":2,"baseline":0,"record":0,"catalog":0,"revocation":0,"settings":0,"server_tls_cas":[],"catalog_pending":null,"catalog_after":null}`
	if string(b) != want {
		t.Fatalf("%s", b)
	}
	var v VersionsResp
	var buf bytes.Buffer
	_ = WriteFrame(&buf, json.RawMessage(b))
	if err := ReadFrame(&buf, &v); err != nil || v.Policy != 2 || v.CatalogPending != nil {
		t.Fatal(err, v)
	}
}

func mustJSON(v any) json.RawMessage { b, _ := json.Marshal(v); return b }
