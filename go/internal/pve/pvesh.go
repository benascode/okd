package pve

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/benascode/okd/go/internal/sshx"
)

// Pvesh is the SSH fallback transport: it runs pvesh on the host, which
// exposes the same API paths and parameters. Worker tasks run
// synchronously under pvesh, so no UPID is returned.
type Pvesh struct {
	ssh *sshx.Client
}

// NewPvesh creates the fallback transport.
func NewPvesh(c *sshx.Client) *Pvesh { return &Pvesh{ssh: c} }

// Name implements Transport.
func (p *Pvesh) Name() string { return "pvesh over SSH" }

var pveshVerbs = map[string]string{"GET": "get", "POST": "create", "PUT": "set", "DELETE": "delete"}

// Command builds the pvesh command line (exported for tests).
func Command(method, path string, params url.Values) (string, error) {
	verb, ok := pveshVerbs[method]
	if !ok {
		return "", errors.New("unsupported method " + method)
	}
	// The HTTPS transport needs escaped path segments (volume IDs contain
	// "/"); pvesh takes the logical path.
	raw, err := url.PathUnescape(path)
	if err != nil {
		return "", err
	}
	args := []string{"pvesh", verb, raw, "--output-format", "json"}
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, v := range params[k] {
			args = append(args, "--"+k, v)
		}
	}
	return sshx.QuoteAll(args...), nil
}

// Do implements Transport.
func (p *Pvesh) Do(ctx context.Context, method, path string, params url.Values, out any) error {
	cmd, err := Command(method, path, params)
	if err != nil {
		return err
	}
	stdout, err := p.ssh.Run(ctx, cmd, nil, nil)
	if err != nil {
		var runErr *sshx.RunError
		if errors.As(err, &runErr) {
			status := 500
			if containsAny(runErr.Msg, "permission denied") {
				status = 403
			}
			return &APIError{Status: status, Message: runErr.Msg}
		}
		return &TransportError{Err: err}
	}
	if out == nil {
		return nil
	}
	return decodePveshOutput(stdout, out)
}

// decodePveshOutput decodes the JSON result. Worker tasks run in the
// foreground under pvesh and print their log first; the result is the
// last line then.
func decodePveshOutput(stdout []byte, out any) error {
	s := strings.TrimSpace(string(stdout))
	if s == "" || s == "null" {
		return nil
	}
	if err := json.Unmarshal([]byte(s), out); err == nil {
		return nil
	}
	lines := strings.Split(s, "\n")
	last := strings.TrimSpace(lines[len(lines)-1])
	if last == "" || last == "null" {
		return nil
	}
	if err := json.Unmarshal([]byte(last), out); err != nil {
		return fmt.Errorf("decode pvesh output: %w", err)
	}
	return nil
}
