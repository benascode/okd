// Package sshx is a small SSH client for the Proxmox host: key or password
// authentication, known_hosts verification with trust-on-first-use, remote
// commands with stdin, and key generation.
package sshx

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// Config describes how to reach the host.
type Config struct {
	Host           string // host or host:port
	User           string
	KeyFile        string // private key; "" disables key auth
	Password       func() (string, error)
	KnownHostsFile string
	// ConfirmHostKey is asked for unknown host keys (trust on first use).
	// nil rejects unknown hosts.
	ConfirmHostKey func(host, fingerprint string) bool
	Timeout        time.Duration
}

// Client is an open SSH connection.
type Client struct {
	c       *ssh.Client
	hostKey ssh.PublicKey
}

// Dial connects and authenticates.
func Dial(ctx context.Context, cfg Config) (*Client, error) {
	addr := cfg.Host
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(addr, "22")
	}
	var auth []ssh.AuthMethod
	if cfg.KeyFile != "" {
		if signer, err := loadSigner(cfg.KeyFile); err == nil {
			auth = append(auth, ssh.PublicKeys(signer))
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	if cfg.Password != nil {
		auth = append(auth, ssh.PasswordCallback(cfg.Password))
		auth = append(auth, ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
			answers := make([]string, len(questions))
			for i := range questions {
				pw, err := cfg.Password()
				if err != nil {
					return nil, err
				}
				answers[i] = pw
			}
			return answers, nil
		}))
	}
	if len(auth) == 0 {
		return nil, fmt.Errorf("no SSH authentication method (key %s missing)", cfg.KeyFile)
	}
	check, err := hostKeyCallback(cfg)
	if err != nil {
		return nil, err
	}
	var hostKey ssh.PublicKey
	hostKeyCallback := func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		if err := check(hostname, remote, key); err != nil {
			return err
		}
		hostKey = key
		return nil
	}
	timeout := cfg.Timeout
	if timeout == 0 {
		timeout = 15 * time.Second
	}
	clientCfg := &ssh.ClientConfig{
		User:            cfg.User,
		Auth:            auth,
		HostKeyCallback: hostKeyCallback,
		Timeout:         timeout,
	}
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	sc, chans, reqs, err := ssh.NewClientConn(conn, addr, clientCfg)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return &Client{c: ssh.NewClient(sc, chans, reqs), hostKey: hostKey}, nil
}

// HostKey is the verified host key of the server.
func (c *Client) HostKey() ssh.PublicKey { return c.hostKey }

// Close closes the connection.
func (c *Client) Close() error { return c.c.Close() }

// Run executes cmd (a shell command line) and returns stdout. stdin may be
// nil. Stderr is returned in the error on failure; with stream set, stdout
// and stderr are copied there live instead of being buffered.
func (c *Client) Run(ctx context.Context, cmd string, stdin io.Reader, stream io.Writer) ([]byte, error) {
	sess, err := c.c.NewSession()
	if err != nil {
		return nil, err
	}
	defer sess.Close()
	var stdout, stderr bytes.Buffer
	sess.Stdin = stdin
	if stream != nil {
		sess.Stdout = stream
		sess.Stderr = stream
	} else {
		sess.Stdout = &stdout
		sess.Stderr = &stderr
	}
	done := make(chan error, 1)
	go func() { done <- sess.Run(cmd) }()
	select {
	case <-ctx.Done():
		_ = sess.Signal(ssh.SIGTERM)
		return nil, ctx.Err()
	case err := <-done:
		if err != nil {
			msg := strings.TrimSpace(stderr.String())
			if msg == "" {
				msg = err.Error()
			}
			return stdout.Bytes(), &RunError{Cmd: firstWord(cmd), Msg: msg, Err: err}
		}
	}
	return stdout.Bytes(), nil
}

// RunError is a remote command that exited with an error.
type RunError struct {
	Cmd string
	Msg string
	Err error
}

func (e *RunError) Error() string { return e.Cmd + ": " + e.Msg }
func (e *RunError) Unwrap() error { return e.Err }

func firstWord(s string) string {
	if f := strings.Fields(s); len(f) > 0 {
		return f[0]
	}
	return s
}

// Quote quotes s for a POSIX shell.
func Quote(s string) string {
	if s != "" && strings.IndexFunc(s, func(r rune) bool {
		safe := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("@%+=:,./_-", r)
		return !safe
	}) < 0 {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}

// QuoteAll quotes and joins words.
func QuoteAll(words ...string) string {
	q := make([]string, len(words))
	for i, w := range words {
		q[i] = Quote(w)
	}
	return strings.Join(q, " ")
}

func loadSigner(path string) (ssh.Signer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	signer, err := ssh.ParsePrivateKey(data)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return signer, nil
}

func hostKeyCallback(cfg Config) (ssh.HostKeyCallback, error) {
	file := cfg.KnownHostsFile
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(file, os.O_CREATE|os.O_RDONLY, 0o600)
	if err != nil {
		return nil, err
	}
	_ = f.Close()
	check, err := knownhosts.New(file)
	if err != nil {
		return nil, err
	}
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		err := check(hostname, remote, key)
		var keyErr *knownhosts.KeyError
		if err == nil || !errors.As(err, &keyErr) {
			return err
		}
		if len(keyErr.Want) > 0 {
			return fmt.Errorf("host key of %s changed - refusing to connect. If the host was reinstalled, "+
				"remove the old key with: ssh-keygen -R '%s' -f '%s' and compare the new fingerprint "+
				"with the host console (otherwise check who answers)", hostname, knownhosts.Normalize(hostname), file)
		}
		fp := ssh.FingerprintSHA256(key)
		if cfg.ConfirmHostKey == nil || !cfg.ConfirmHostKey(hostname, fp) {
			return fmt.Errorf("unknown host key %s for %s", fp, hostname)
		}
		line := knownhosts.Line([]string{knownhosts.Normalize(hostname)}, key)
		af, err := os.OpenFile(file, os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		defer af.Close()
		_, err = fmt.Fprintln(af, line)
		return err
	}, nil
}

// EnsureKey creates an ed25519 key pair at path (and path.pub) if the
// private key does not exist and returns the public key in authorized_keys
// format. An existing private key is never replaced; a missing .pub file
// is derived from it.
func EnsureKey(path, comment string) (string, bool, error) {
	if _, err := os.Stat(path); err == nil {
		signer, err := loadSigner(path)
		if err != nil {
			return "", false, err
		}
		pub := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))) + " " + comment
		if data, err := os.ReadFile(path + ".pub"); err == nil {
			// Exactly one key, the private key's: this line gets authorized
			// for root on the host.
			stored, _, _, rest, perr := ssh.ParseAuthorizedKey(data)
			if perr != nil || len(bytes.TrimSpace(rest)) > 0 || !bytes.Equal(stored.Marshal(), signer.PublicKey().Marshal()) {
				return "", false, fmt.Errorf("%s.pub must contain exactly the public key of %s - remove or fix it", path, path)
			}
			return strings.TrimSpace(string(data)), false, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", false, err
		}
		if err := os.WriteFile(path+".pub", []byte(pub+"\n"), 0o644); err != nil { //nolint:gosec // public key
			return "", false, err
		}
		return pub, false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", false, err
	}
	pubKey, privKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", false, err
	}
	block, err := ssh.MarshalPrivateKey(privKey, comment)
	if err != nil {
		return "", false, err
	}
	sshPub, err := ssh.NewPublicKey(pubKey)
	if err != nil {
		return "", false, err
	}
	authorized := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))) + " " + comment
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", false, err
	}
	// O_EXCL: never truncate a key that appeared in the meantime.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", false, err
	}
	if _, err := f.Write(pem.EncodeToMemory(block)); err != nil {
		_ = f.Close()
		return "", false, err
	}
	if err := f.Close(); err != nil {
		return "", false, err
	}
	if err := os.WriteFile(path+".pub", []byte(authorized+"\n"), 0o644); err != nil { //nolint:gosec // public key
		return "", false, err
	}
	return authorized, true, nil
}

// AuthorizeKey appends pubKey to ~/.ssh/authorized_keys on the host unless
// it is already there.
func (c *Client) AuthorizeKey(ctx context.Context, pubKey string) (bool, error) {
	fields := strings.Fields(pubKey)
	if len(fields) < 2 {
		return false, errors.New("invalid public key")
	}
	cmd := `set -e; umask 077; mkdir -p ~/.ssh; touch ~/.ssh/authorized_keys; ` +
		`if grep -qF ` + Quote(fields[1]) + ` ~/.ssh/authorized_keys; then echo present; ` +
		`else cat >> ~/.ssh/authorized_keys && echo added; fi`
	out, err := c.Run(ctx, cmd, strings.NewReader(pubKey+"\n"), nil)
	if err != nil {
		return false, err
	}
	return strings.TrimSpace(string(out)) == "added", nil
}
