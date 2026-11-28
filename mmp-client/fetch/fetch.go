// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package fetch downloads an artifact over HTTPS (the Linux download unit and the Windows agent, LLD Client 4.4, 8.9).
package fetch

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"time"

	"mmp/client/trust"
	"mmp/common/artifact"
	"mmp/common/payload"
)

// Get fetches rawURL to out (the "mmp-executor fetch" command inside the download unit, and the agent's
// download on Windows, LLD Client 4.4 step 3): redirects only to an allowed prefix (at most 5), at most maxBytes,
// TLS with the system roots plus the MMP server TLS CA (the artifact store's certificate). proxy is "" or the proxy
// URL with credentials.
func Get(ctx context.Context, rawURL, out, proxy string, tf *trust.File, allow []string, maxBytes int64) error {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if tf != nil {
		if cas, err := trust.CAs([]payload.TLSCA{tf.ServerTLSCA}); err == nil {
			for _, c := range cas {
				pool.AddCert(c)
			}
		}
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}, ForceAttemptHTTP2: true}
	if proxy != "" {
		pu, err := url.Parse(proxy)
		if err != nil {
			return errors.New("bad proxy URL")
		}
		tr.Proxy = http.ProxyURL(pu)
	}
	spec := &payload.ArtifactSpec{Origins: allow}
	c := &http.Client{Transport: tr, Timeout: time.Hour, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) > 5 {
			return errors.New("more than 5 redirects")
		}
		if !artifact.Allowed(spec, r.URL.String()) {
			return fmt.Errorf("redirect to %s outside the allowed origins", r.URL.Redacted())
		}
		return nil
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s", rawURL, resp.Status)
	}
	f, err := os.OpenFile(out, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	n, err := io.Copy(f, io.LimitReader(resp.Body, maxBytes+1))
	if err == nil && n > maxBytes {
		err = fmt.Errorf("larger than %d bytes", maxBytes)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(out)
	}
	return err
}
