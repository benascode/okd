package pve

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync/atomic"
	"time"
)

// HTTPS is the API transport (https://<host>:8006/api2/json).
type HTTPS struct {
	base   string
	client *http.Client

	token string                 // "user@realm!id=secret" (API token auth)
	pin   atomic.Pointer[string] // pinned SHA-256 (hex), if any
	// ticket auth (root@pam password login)
	ticket string
	csrf   string
}

// HTTPSOptions configures the API transport.
type HTTPSOptions struct {
	// Fingerprint pins the server certificate (SHA-256, hex, colons
	// optional). Empty means: VerifyChain decides.
	Fingerprint string
	// VerifyChain checks the certificate against the system trust store
	// and the host name (the runner trusts the Proxmox root CA). Without
	// it and without Fingerprint the certificate is not verified, only
	// for interactive trust on first use.
	VerifyChain bool
	Timeout     time.Duration
}

// NewHTTPS creates the API transport for host ("host" or "host:port" or a
// full https:// URL ending in /api2/json).
func NewHTTPS(host string, opts HTTPSOptions) (*HTTPS, error) {
	base := host
	if !strings.HasPrefix(base, "https://") {
		if !strings.Contains(base, ":") {
			base += ":8006"
		}
		base = "https://" + base + "/api2/json"
	}
	base = strings.TrimSuffix(base, "/")
	u, err := url.Parse(base)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid Proxmox API URL %q", host)
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	h := &HTTPS{base: base}
	if opts.Fingerprint != "" {
		fp := normalizeFingerprint(opts.Fingerprint)
		if b, err := hex.DecodeString(fp); err != nil || len(b) != sha256.Size {
			return nil, fmt.Errorf("fingerprint %q is not a SHA-256 fingerprint", opts.Fingerprint)
		}
		h.pin.Store(&fp)
		// Verification is done by pinning instead of the CA chain;
		// VerifyConnection also runs for resumed sessions.
		tlsCfg.InsecureSkipVerify = true
		tlsCfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errCertificate
			}
			sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if hex.EncodeToString(sum[:]) != *h.pin.Load() {
				return fmt.Errorf("%w: fingerprint mismatch", errCertificate)
			}
			return nil
		}
	} else if !opts.VerifyChain {
		tlsCfg.InsecureSkipVerify = true // trust on first use, see VerifyChain
	}
	timeout := opts.Timeout
	if timeout == 0 {
		timeout = 60 * time.Second
	}
	h.client = &http.Client{
		Timeout:   timeout,
		Transport: &http.Transport{TLSClientConfig: tlsCfg, Proxy: http.ProxyFromEnvironment},
	}
	return h, nil
}

// Repin replaces the pinned certificate (DER) after a tool installed a
// new one itself; open connections are closed. Returns the new
// fingerprint, or "" if this transport does not pin.
func (h *HTTPS) Repin(der []byte) string {
	if h.pin.Load() == nil {
		return ""
	}
	sum := sha256.Sum256(der)
	fp := hex.EncodeToString(sum[:])
	h.pin.Store(&fp)
	if tr, ok := h.client.Transport.(*http.Transport); ok {
		tr.CloseIdleConnections()
	}
	return fp
}

// ServerFingerprint returns the SHA-256 fingerprint (hex with colons) of
// the API certificate, for trust on first use.
func ServerFingerprint(ctx context.Context, host string) (string, error) {
	h, err := NewHTTPS(host, HTTPSOptions{})
	if err != nil {
		return "", err
	}
	u, _ := url.Parse(h.base)
	d := tls.Dialer{Config: &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true}}
	conn, err := d.DialContext(ctx, "tcp", u.Host)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	certs := conn.(*tls.Conn).ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return "", errors.New("no server certificate")
	}
	sum := sha256.Sum256(certs[0].Raw)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":"), nil
}

func normalizeFingerprint(fp string) string {
	return strings.ToLower(strings.ReplaceAll(strings.TrimSpace(fp), ":", ""))
}

// Name implements Transport.
func (h *HTTPS) Name() string { return "Proxmox API (" + h.base + ")" }

// UseToken authenticates with an API token ("user@realm!tokenid", secret).
func (h *HTTPS) UseToken(id, secret string) { h.token = id + "=" + secret }

// Login authenticates with user and password (ticket + CSRF token).
func (h *HTTPS) Login(ctx context.Context, user, password string) error {
	form := url.Values{"username": {user}, "password": {password}}
	var data struct {
		Ticket string `json:"ticket"`
		CSRF   string `json:"CSRFPreventionToken"`
	}
	if err := h.Do(ctx, "POST", "/access/ticket", form, &data); err != nil {
		var apiErr *APIError
		if errors.As(err, &apiErr) && apiErr.Status == 401 {
			return &TransportError{Err: fmt.Errorf("login as %s failed", user), Permanent: true}
		}
		return err
	}
	if data.Ticket == "" {
		return &TransportError{Err: fmt.Errorf("login as %s returned no ticket", user), Permanent: true}
	}
	h.ticket, h.csrf = data.Ticket, data.CSRF
	return nil
}

// Do implements Transport.
func (h *HTTPS) Do(ctx context.Context, method, path string, params url.Values, out any) error {
	endpoint := h.base + path
	var body io.Reader
	if method == "GET" || method == "DELETE" {
		if len(params) > 0 {
			endpoint += "?" + params.Encode()
		}
	} else {
		body = strings.NewReader(params.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	switch {
	case h.token != "":
		req.Header.Set("Authorization", "PVEAPIToken="+h.token)
	case h.ticket != "":
		req.AddCookie(&http.Cookie{Name: "PVEAuthCookie", Value: h.ticket}) //nolint:gosec // request cookie, attributes do not apply
		if method != "GET" {
			req.Header.Set("CSRFPreventionToken", h.csrf)
		}
	}
	resp, err := h.client.Do(req)
	if err != nil {
		// A pinned certificate that does not match stays wrong on retry.
		return &TransportError{Err: err, Permanent: errors.Is(err, errCertificate)}
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized && path != "/access/ticket" {
		return &TransportError{Err: fmt.Errorf("authentication failed (%s)", resp.Status), Permanent: true}
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return &TransportError{Err: err}
	}
	if resp.StatusCode >= 300 {
		return &APIError{Status: resp.StatusCode, Message: apiMessage(resp.Status, raw)}
	}
	return decodeData(raw, out)
}

// errCertificate marks a server certificate that fails the pin.
var errCertificate = errors.New("server certificate not trusted")

// RetryReads makes Client repeat failed reads on this transport: HTTP
// connections can drop between requests (keep-alive closed by pveproxy).
func (h *HTTPS) RetryReads() bool { return true }

// apiMessage builds a readable message from the status line (Proxmox puts
// the error text into the reason phrase), the optional {"errors": {...}}
// member and any plain-text body.
func apiMessage(status string, raw []byte) string {
	msg := status
	if _, reason, ok := strings.Cut(status, " "); ok {
		msg = reason
	}
	var body struct {
		Errors map[string]string `json:"errors"`
	}
	switch {
	case json.Unmarshal(raw, &body) == nil:
		if len(body.Errors) > 0 {
			keys := make([]string, 0, len(body.Errors))
			for k := range body.Errors {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			parts := make([]string, 0, len(keys))
			for _, k := range keys {
				parts = append(parts, k+": "+strings.TrimSpace(body.Errors[k]))
			}
			msg += " (" + strings.Join(parts, "; ") + ")"
		}
	case len(raw) > 0 && len(raw) < 1024:
		msg += ": " + strings.TrimSpace(string(raw))
	}
	return msg
}

func decodeData(raw []byte, out any) error {
	if out == nil {
		return nil
	}
	var envelope struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}
	if len(bytes.TrimSpace(envelope.Data)) == 0 || string(envelope.Data) == "null" {
		return nil
	}
	return json.Unmarshal(envelope.Data, out)
}
