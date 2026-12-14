package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/benascode/okd/go/internal/sshx"
)

// ctr runs single commands on the Proxmox host over SSH, or in one of its
// LXC containers through "pct exec" (there is no API for either). Every
// argument is quoted: the steps are plain Go instead of shell scripts.
type ctr struct {
	s    *session
	vmid int      // 0: the host itself
	env  []string // KEY=VALUE, passed through env(1)
}

func (s *session) ctr(vmid int, env ...string) ctr { return ctr{s: s, vmid: vmid, env: env} }

// onHost runs commands on the Proxmox host.
func (s *session) onHost(env ...string) ctr { return ctr{s: s, env: env} }

func (c ctr) where() string {
	if c.vmid == 0 {
		return "host"
	}
	return "container " + itoa(c.vmid)
}

func (c ctr) line(argv []string) string {
	var words []string
	if c.vmid != 0 {
		words = []string{"pct", "exec", itoa(c.vmid), "--"}
	}
	if len(c.env) > 0 {
		words = append(append(words, "env"), c.env...)
	}
	return sshx.QuoteAll(append(words, argv...)...)
}

func (c ctr) exec(ctx context.Context, stdin io.Reader, stream io.Writer, argv []string) ([]byte, error) {
	cl, err := c.s.SSH(ctx)
	if err != nil {
		return nil, err
	}
	out, err := cl.Run(ctx, c.line(argv), stdin, stream)
	if err != nil {
		return out, fmt.Errorf("%s: %s: %w", c.where(), argv[0], err)
	}
	return out, nil
}

// run executes argv and streams its output.
func (c ctr) run(ctx context.Context, argv ...string) error {
	_, err := c.exec(ctx, nil, &prefixWriter{w: c.s.a.out}, argv)
	return err
}

// quiet executes argv and drops its output (shown only on failure).
func (c ctr) quiet(ctx context.Context, argv ...string) error {
	_, err := c.exec(ctx, nil, nil, argv)
	return err
}

// output executes argv and returns its trimmed stdout.
func (c ctr) output(ctx context.Context, argv ...string) (string, error) {
	out, err := c.exec(ctx, nil, nil, argv)
	return strings.TrimSpace(string(out)), err
}

// input executes argv with stdin (e.g. a token, never on a command line).
func (c ctr) input(ctx context.Context, stdin io.Reader, argv ...string) error {
	_, err := c.exec(ctx, stdin, &prefixWriter{w: c.s.a.out}, argv)
	return err
}

// test reports whether argv exits with 0 (true) or 1 (false, as test(1),
// id(1) and grep(1) answer "no"); any other failure - another exit code,
// SSH, pct, a missing command - is an error.
func (c ctr) test(ctx context.Context, argv ...string) (bool, error) {
	_, err := c.exec(ctx, nil, nil, argv)
	var exit *ssh.ExitError
	switch {
	case err == nil:
		return true, nil
	case errors.As(err, &exit) && exit.ExitStatus() == 1:
		return false, nil
	default:
		return false, err
	}
}

// withSecret runs argv in dir with secret (from stdin) in the environment
// variable name: config.sh and gitlab-runner read a token only from the
// command line or the environment, and a command line is visible to every
// process. The one-line shell takes dir and argv as arguments; nothing is
// interpolated into it.
func (c ctr) withSecret(ctx context.Context, secret, name, dir string, argv ...string) error {
	sh := []string{"sh", "-c", `cd "$1" && shift && export ` + name + `="$(cat)" && exec "$@"`, "sh", dir}
	return c.input(ctx, strings.NewReader(secret), append(sh, argv...)...)
}

// writeFile replaces path with data: written to a temporary file next to
// it (mode set before the content arrives) and renamed over path only
// after the transfer, so an interrupted run never leaves a truncated file.
func (c ctr) writeFile(ctx context.Context, path string, data []byte, mode os.FileMode) error {
	tmp, err := c.output(ctx, "mktemp", path+".okdctl.XXXXXX")
	if err != nil {
		return err
	}
	err = c.quiet(ctx, "chmod", fmt.Sprintf("%04o", mode.Perm()), tmp)
	if err == nil {
		_, err = c.exec(ctx, bytes.NewReader(data), nil, []string{"dd", "of=" + tmp, "status=none"})
	}
	if err == nil {
		err = c.quiet(ctx, "mv", "-f", tmp, path)
	}
	if err != nil {
		_ = c.quiet(context.WithoutCancel(ctx), "rm", "-f", tmp)
	}
	return err
}

// iacKeys returns the lines of authorized_keys of the SSH user on the host
// with the comment "iac" (the administrator keys), for new guests.
func (s *session) iacKeys(ctx context.Context) (string, error) {
	h := s.onHost()
	// Relative to the home directory of the SSH user (SSH starts there).
	const file = ".ssh/authorized_keys"
	if ok, err := h.test(ctx, "test", "-f", file); err != nil || !ok {
		return "", err
	}
	data, err := h.output(ctx, "cat", file)
	if err != nil {
		return "", err
	}
	return iacKeyLines(data), nil
}

func iacKeyLines(authorizedKeys string) string {
	var keys []string
	for _, l := range strings.Split(authorizedKeys, "\n") {
		if l = strings.TrimRight(l, "\r"); strings.HasSuffix(l, " iac") {
			keys = append(keys, l)
		}
	}
	return strings.Join(keys, "\n")
}
