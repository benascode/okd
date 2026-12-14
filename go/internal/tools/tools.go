// Package tools installs the pinned, checksum-verified toolchain used by
// CI and deploy jobs: OpenTofu, a Python venv for Ansible and, for lint
// jobs, tflint, golangci-lint and the Python lint tools.
package tools

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Tool is one pinned binary release.
type Tool struct {
	Name    string
	Version string
	// URL with {version} and {arch} placeholders.
	URL string
	// SHA256 per architecture (amd64, arm64).
	SHA256 map[string]string
	// Member is the path of the binary inside the archive.
	Member string
	// VersionArgs prints a line containing Version.
	VersionArgs []string
	Dev         bool
}

// Pinned releases. Update version and both checksums together.
var Pinned = []Tool{
	{
		Name: "tofu", Version: "1.13.11",
		URL: "https://github.com/opentofu/opentofu/releases/download/v{version}/tofu_{version}_linux_{arch}.zip",
		SHA256: map[string]string{
			"amd64": "3bbd03884e96daa05e11c94ae3d785ba4506d945993c636868eb9b847e3298ba",
			"arm64": "9ac9aba534832edfa9d667a818841374ec04c3355dd22d746fc3ca66a50f4c6a",
		},
		Member: "tofu", VersionArgs: []string{"version"},
	},
	{
		Name: "tflint", Version: "0.66.0", Dev: true,
		URL: "https://github.com/terraform-linters/tflint/releases/download/v{version}/tflint_linux_{arch}.zip",
		SHA256: map[string]string{
			"amd64": "22be11cadc25cd02401e94c0ccc91aa63467debb8485c2a755d98f4c0a9d1e2e",
			"arm64": "1105a0a5ddee7cdac7957a3475571a946b839192ea1bc0c722c6c4686001067e",
		},
		Member: "tflint", VersionArgs: []string{"--version"},
	},
	{
		Name: "golangci-lint", Version: "2.16.0", Dev: true,
		URL: "https://github.com/golangci/golangci-lint/releases/download/v{version}/golangci-lint-{version}-linux-{arch}.tar.gz",
		SHA256: map[string]string{
			"amd64": "9bb2f6f4a1d527a30f4dbf185efcb6435e86578f3bef62eb0a476467ca15e758",
			"arm64": "528fd13315d32c624407cbd1f8e0193cbb469c3911ff5c998fbc5a40091e1066",
		},
		Member: "golangci-lint-{version}-linux-{arch}/golangci-lint", VersionArgs: []string{"version"},
	},
}

// Options controls an installation.
type Options struct {
	Dir      string // tools directory (bin/, venv/)
	RepoRoot string // for ansible/requirements*.txt
	Dev      bool
	Arch     string // default runtime.GOARCH
	Log      io.Writer
	HTTP     *http.Client
}

// Install installs everything and returns the directories for PATH.
func Install(ctx context.Context, o Options) ([]string, error) {
	if runtime.GOOS != "linux" {
		return nil, fmt.Errorf("tools install supports linux only (CI runners), not %s", runtime.GOOS)
	}
	if o.Arch == "" {
		o.Arch = runtime.GOARCH
	}
	if o.Log == nil {
		o.Log = io.Discard
	}
	if o.HTTP == nil {
		o.HTTP = &http.Client{Timeout: 10 * time.Minute}
	}
	bin := filepath.Join(o.Dir, "bin")
	if err := os.MkdirAll(bin, 0o750); err != nil {
		return nil, err
	}
	// Jobs sharing the directory (GitLab shell runner) install one after
	// the other.
	unlock, err := lock(filepath.Join(o.Dir, ".lock"))
	if err != nil {
		return nil, err
	}
	defer unlock()
	for _, t := range Pinned {
		if t.Dev && !o.Dev {
			continue
		}
		if err := installTool(ctx, o, t, bin); err != nil {
			return nil, fmt.Errorf("%s: %w", t.Name, err)
		}
	}
	venv := filepath.Join(o.Dir, "venv")
	if err := installVenv(ctx, o, venv); err != nil {
		return nil, err
	}
	return []string{bin, filepath.Join(venv, "bin")}, nil
}

func expand(s string, t Tool, arch string) string {
	return strings.NewReplacer("{version}", t.Version, "{arch}", arch).Replace(s)
}

func installTool(ctx context.Context, o Options, t Tool, bin string) error {
	dest := filepath.Join(bin, t.Name)
	if out, err := exec.CommandContext(ctx, dest, t.VersionArgs...).Output(); err == nil &&
		hasVersion(firstLine(out), t.Version) {
		fmt.Fprintf(o.Log, "%s %s already installed\n", t.Name, t.Version)
		return nil
	}
	sum, ok := t.SHA256[o.Arch]
	if !ok {
		return fmt.Errorf("unsupported architecture %s", o.Arch)
	}
	u := expand(t.URL, t, o.Arch)
	fmt.Fprintf(o.Log, "downloading %s\n", u)
	data, err := download(ctx, o.HTTP, u)
	if err != nil {
		return err
	}
	if err := Verify(data, sum); err != nil {
		return err
	}
	member := expand(t.Member, t, o.Arch)
	var bin2 []byte
	if strings.HasSuffix(u, ".zip") {
		bin2, err = fromZip(data, member)
	} else {
		bin2, err = fromTarGz(data, member)
	}
	if err != nil {
		return err
	}
	tmp := dest + ".tmp"
	if err := os.WriteFile(tmp, bin2, 0o755); err != nil { //nolint:gosec // executable
		return err
	}
	return os.Rename(tmp, dest)
}

// hasVersion reports whether line contains version as a whole word
// ("v1.17.2" or "1.17.2", not "1.17.20").
func hasVersion(line, version string) bool {
	for _, f := range strings.Fields(line) {
		if strings.TrimPrefix(strings.Trim(f, ",()"), "v") == version {
			return true
		}
	}
	return false
}

func firstLine(b []byte) string {
	s, _, _ := strings.Cut(string(b), "\n")
	return s
}

// Verify checks data against a hex SHA-256.
func Verify(data []byte, want string) error {
	sum := sha256.Sum256(data)
	if got := hex.EncodeToString(sum[:]); got != strings.ToLower(want) {
		return fmt.Errorf("checksum mismatch: got %s, want %s", got, want)
	}
	return nil
}

func download(ctx context.Context, client *http.Client, u string) ([]byte, error) {
	var lastErr error
	for attempt := 1; attempt <= 3; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		resp, err := client.Do(req)
		if err == nil {
			data, rerr := io.ReadAll(io.LimitReader(resp.Body, 512<<20))
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK && rerr == nil {
				return data, nil
			}
			err = rerr
			if err == nil {
				err = fmt.Errorf("GET %s: %s", u, resp.Status)
			}
		}
		lastErr = err
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Duration(attempt) * 2 * time.Second):
		}
	}
	return nil, lastErr
}

func fromZip(data []byte, member string) ([]byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, err
	}
	for _, f := range zr.File {
		if f.Name == member {
			rc, err := f.Open()
			if err != nil {
				return nil, err
			}
			defer rc.Close()
			return io.ReadAll(io.LimitReader(rc, 512<<20))
		}
	}
	return nil, fmt.Errorf("%s not found in archive", member)
}

func fromTarGz(data []byte, member string) ([]byte, error) {
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil, fmt.Errorf("%s not found in archive", member)
		}
		if err != nil {
			return nil, err
		}
		if h.Name == member {
			return io.ReadAll(io.LimitReader(tr, 512<<20))
		}
	}
}

func installVenv(ctx context.Context, o Options, venv string) error {
	python := filepath.Join(venv, "bin", "python")
	if _, err := os.Stat(python); err != nil {
		if err := run(ctx, o.Log, "python3", "-m", "venv", venv); err != nil {
			return err
		}
	}
	files := []string{"ansible/requirements.txt"}
	if o.Dev {
		files = append(files, "ansible/requirements-dev.txt")
	}
	for _, f := range files {
		if err := run(ctx, o.Log, filepath.Join(venv, "bin", "pip"), "install", "--quiet",
			"--disable-pip-version-check", "-r", filepath.Join(o.RepoRoot, f)); err != nil {
			return err
		}
	}
	return nil
}

func run(ctx context.Context, log io.Writer, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return nil
}
