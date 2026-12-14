// Package pve talks to the Proxmox VE API. Every call goes through a
// Transport: the HTTPS API (primary) or pvesh over SSH (fallback). pvesh
// exposes the same paths and parameters as the API, so all operations are
// written once against Client.
package pve

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"sync"
	"time"
)

// retrier is implemented by transports whose failed reads are worth
// repeating (HTTPS); SSH errors are cached per session, so retrying them
// would only add delay.
type retrier interface{ RetryReads() bool }

func retries(t Transport) bool {
	r, ok := t.(retrier)
	return ok && r.RetryReads()
}

// readRetries are the pauses before repeating a read that failed on the
// transport (e.g. a keep-alive connection the proxy just closed); only
// after them does the client switch to the fallback.
var readRetries = []time.Duration{500 * time.Millisecond, 2 * time.Second}

// Transport executes one API call and decodes the "data" member into out
// (out may be nil).
type Transport interface {
	Do(ctx context.Context, method, path string, params url.Values, out any) error
	Name() string
}

// TransportError marks failures to reach or authenticate against the API
// (as opposed to the API rejecting a request). Only these trigger the
// fallback.
type TransportError struct {
	Err error
	// Permanent marks failures a retry cannot fix (authentication,
	// untrusted certificate); they go to the fallback immediately.
	Permanent bool
}

func (e *TransportError) Error() string { return e.Err.Error() }
func (e *TransportError) Unwrap() error { return e.Err }

// APIError is a request the API answered with an error status.
type APIError struct {
	Status  int
	Message string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("proxmox API: %d %s", e.Status, e.Message)
}

// NotFound reports whether err is an API error for a missing object.
func NotFound(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	return apiErr.Status == 404 || containsAny(apiErr.Message, "does not exist", "not found", "no such")
}

// Client runs calls on the primary transport. A read that fails with a
// TransportError is retried (readRetries); if it still fails, the client
// switches to the fallback for the rest of the session.
type Client struct {
	retries  []time.Duration
	mu       sync.Mutex
	primary  Transport
	fallback Transport
	active   Transport
	log      io.Writer
}

// NewClient creates a client; fallback may be nil.
func NewClient(primary, fallback Transport, log io.Writer) *Client {
	if log == nil {
		log = io.Discard
	}
	return &Client{primary: primary, fallback: fallback, active: primary, log: log, retries: readRetries}
}

// Do performs one call.
func (c *Client) Do(ctx context.Context, method, path string, params url.Values, out any) error {
	c.mu.Lock()
	t := c.active
	c.mu.Unlock()
	if t == nil {
		return errors.New("no transport configured")
	}
	err := t.Do(ctx, method, path, params, out)
	// A failed write may still have reached the host (timeout after the
	// request was sent); replaying it could duplicate it or lose a token.
	// Reads are safe to repeat.
	if method != "GET" || !isTransportErr(err) {
		return err
	}
	for _, wait := range c.retries {
		if !retries(t) || isPermanent(err) {
			break
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
		c.mu.Lock()
		t = c.active // another call may have switched meanwhile
		c.mu.Unlock()
		if err = t.Do(ctx, method, path, params, out); !isTransportErr(err) {
			return err
		}
	}
	// A cancelled call must not move the whole session to the fallback.
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if c.fallback == nil || t == c.fallback {
		return err
	}
	c.mu.Lock()
	if c.active == c.primary {
		fmt.Fprintf(c.log, "[!] %s unavailable (%v) - falling back to %s\n", c.primary.Name(), err, c.fallback.Name())
		c.active = c.fallback
	}
	c.mu.Unlock()
	return c.fallback.Do(ctx, method, path, params, out)
}

func isTransportErr(err error) bool {
	var terr *TransportError
	return errors.As(err, &terr)
}

func isPermanent(err error) bool {
	var terr *TransportError
	return errors.As(err, &terr) && terr.Permanent
}

// Get is Do with GET.
func (c *Client) Get(ctx context.Context, path string, params url.Values, out any) error {
	return c.Do(ctx, "GET", path, params, out)
}

// Post is Do with POST.
func (c *Client) Post(ctx context.Context, path string, params url.Values, out any) error {
	return c.Do(ctx, "POST", path, params, out)
}

// Put is Do with PUT.
func (c *Client) Put(ctx context.Context, path string, params url.Values) error {
	return c.Do(ctx, "PUT", path, params, nil)
}

// Delete is Do with DELETE.
func (c *Client) Delete(ctx context.Context, path string, params url.Values) error {
	return c.Do(ctx, "DELETE", path, params, nil)
}
