// Package gateway is the HTTP client for one kube-secret-gateway.
//
// It speaks only GET /exposures/{name}: one request returns every configured
// key from one version of the Kubernetes Secret, under one ETag.
package gateway

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"kube-secret-gateway-agent/internal/config"
)

// MaxExposureBytes caps the response body. A Kubernetes Secret holds at most
// 1 MiB, which base64 inflates by a third; the rest is headroom. The limit
// exists so that a misdirected request cannot exhaust memory.
const MaxExposureBytes = 8 << 20

// ErrNotModified reports that the gateway answered 304: the exposure is
// byte-for-byte what the ETag described, and nothing needs to be installed.
var ErrNotModified = errors.New("exposure not modified")

// ErrUnauthorized reports that the gateway answered 401.
var ErrUnauthorized = errors.New("the username or password is wrong")

// Client fetches exposures. It is safe for concurrent use.
type Client struct {
	base    *url.URL
	http    *http.Client
	version string
}

// New returns a client for the configured gateway. When CAFile is set it is
// the only authority trusted for the connection, so a certificate from any
// other CA is refused even if the system pool would accept it.
func New(g config.Gateway, version string) (*Client, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if g.CAFile != "" {
		pem, err := os.ReadFile(g.CAFile)
		if err != nil {
			return nil, fmt.Errorf("gateway caFile: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("gateway caFile %s: no certificate found", g.CAFile)
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	} else {
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	return &Client{
		base: g.URL,
		http: &http.Client{
			Transport: transport,
			Timeout:   g.Timeout,
			// ksg never redirects. Following a redirect would send the
			// credentials again, possibly over plain HTTP, so the redirect
			// response is returned and reported instead.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		version: version,
	}, nil
}

// Result is one fetched version of an exposure.
type Result struct {
	// Values are the Secret's keys, decoded. It is only the keys the exposure
	// serves, which may be more than a caller installs.
	Values map[string][]byte
	// ETag identifies this version. Sending it back as etag on the next fetch
	// yields ErrNotModified while nothing has changed.
	ETag string
}

// Fetch returns the exposure, or ErrNotModified when etag still
// describes it. An empty etag always fetches.
func (c *Client) Fetch(ctx context.Context, exposure, etag, username, password string) (*Result, error) {
	target := c.base.JoinPath("exposures", exposure)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "kube-secret-gateway-agent/"+c.version)
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	req.SetBasicAuth(username, password)

	resp, err := c.http.Do(req)
	if err != nil {
		// The URL is kept, but never the request headers, which carry the
		// credentials.
		return nil, fmt.Errorf("GET %s: %w", target.Redacted(), err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		_ = resp.Body.Close()
	}()

	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotModified:
		return nil, ErrNotModified
	default:
		return nil, statusError(exposure, resp)
	}

	newETag := resp.Header.Get("ETag")
	if newETag == "" {
		return nil, fmt.Errorf("exposure %q: 200 without an ETag: this is not a kube-secret-gateway exposure endpoint", exposure)
	}
	var values map[string][]byte
	dec := json.NewDecoder(io.LimitReader(resp.Body, MaxExposureBytes))
	if err := dec.Decode(&values); err != nil {
		return nil, fmt.Errorf("exposure %q: malformed response: %w", exposure, err)
	}
	if values == nil {
		return nil, fmt.Errorf("exposure %q: response is JSON null, not an object", exposure)
	}
	// An exposure response is exactly one JSON object.
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("exposure %q: trailing data after the response", exposure)
	}
	return &Result{Values: values, ETag: newETag}, nil
}

// statusError turns a response into an error that says what to check. The
// gateway deliberately answers several different situations with the same
// status, so the text names each of them rather than guessing.
func statusError(exposure string, resp *http.Response) error {
	switch resp.StatusCode {
	case http.StatusUnauthorized:
		return fmt.Errorf("exposure %q: 401: %w", exposure, ErrUnauthorized)
	case http.StatusNotFound:
		return fmt.Errorf("exposure %q: 404: either the exposure is not configured on the gateway, "+
			"or this client's address is outside its allowedCidrs", exposure)
	case http.StatusServiceUnavailable:
		return fmt.Errorf("exposure %q: 503: the gateway is running but a Kubernetes Secret is not in the "+
			"expected state, such as a configured key that the source Secret does not have; "+
			"check the gateway's logs and metrics", exposure)
	case http.StatusMethodNotAllowed:
		return fmt.Errorf("exposure %q: 405: the URL is not a kube-secret-gateway exposure endpoint", exposure)
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return fmt.Errorf("exposure %q: %s: refused to follow a redirect to %s; ksg never redirects, "+
			"so gateway.url probably names the wrong scheme, host or path", exposure, resp.Status, location(resp))
	}
	return fmt.Errorf("exposure %q: unexpected status %s", exposure, resp.Status)
}

// location renders a redirect target for an error message, without the
// credentials, query or fragment it might carry, which can hold tokens.
func location(resp *http.Response) string {
	target := resp.Header.Get("Location")
	if target == "" {
		return "an unspecified location"
	}
	var u *url.URL
	var err error
	if resp.Request != nil && resp.Request.URL != nil {
		u, err = resp.Request.URL.Parse(target)
	} else {
		u, err = url.Parse(target)
	}
	if err != nil {
		return "an unparseable location"
	}
	u.RawQuery, u.Fragment = "", ""
	return strconv.Quote(truncate(u.Redacted(), 256))
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "") + "..."
}

// Timeout reports the per-request timeout, for logging at startup.
func (c *Client) Timeout() time.Duration { return c.http.Timeout }

// BaseURL reports the gateway base URL, for logging at startup.
func (c *Client) BaseURL() string { return c.base.Redacted() }
