// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package artifacts_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"mmp/server/internal/artifacts"
	"mmp/server/internal/testdb"
)

// TestStore: an upload is kept under its SHA-256 (once), listed, and served at /v1/artifacts/{sha256} with range
// requests; anything else is 404.
func TestStore(t *testing.T) {
	d, _ := testdb.New(t)
	dir := t.TempDir()
	st := &artifacts.Store{DB: d, Dir: filepath.Join(dir, "store")}
	src := filepath.Join(dir, "mmp-client_0.7.1_amd64.deb")
	body := []byte("package bytes, not really a deb")
	os.WriteFile(src, body, 0o600)
	sum, n, err := st.Upload(context.Background(), src, "admin:test")
	h := sha256.Sum256(body)
	if err != nil || sum != hex.EncodeToString(h[:]) || n != int64(len(body)) {
		t.Fatalf("upload: %s %d %v", sum, n, err)
	}
	if again, _, err := st.Upload(context.Background(), src, "admin:test"); err != nil || again != sum {
		t.Fatalf("second upload: %s %v", again, err)
	}
	l, err := st.List(context.Background())
	if err != nil || len(l) != 1 || l[0].Name != "mmp-client_0.7.1_amd64.deb" || l[0].UploadedBy != "admin:test" {
		t.Fatalf("list: %+v %v", l, err)
	}
	srv := httptest.NewServer(st.Handler())
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/v1/artifacts/" + sum)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(got) != string(body) || resp.Header.Get("ETag") != `"`+sum+`"` {
		t.Fatalf("GET: %d %q", resp.StatusCode, got)
	}
	req, _ := http.NewRequest("GET", srv.URL+"/v1/artifacts/"+sum, nil)
	req.Header.Set("Range", "bytes=0-6")
	resp, _ = http.DefaultClient.Do(req)
	got, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 206 || string(got) != "package" {
		t.Fatalf("range: %d %q", resp.StatusCode, got)
	}
	for _, p := range []string{"0000000000000000000000000000000000000000000000000000000000000000", "../../etc/passwd", "ABC"} {
		resp, _ := http.Get(srv.URL + "/v1/artifacts/" + p)
		if resp.StatusCode != 404 {
			t.Fatalf("%s: %d", p, resp.StatusCode)
		}
		resp.Body.Close()
	}
}
