package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"
)

// Pinned runner and toolchain releases (checksums from the release pages).
const (
	ghRunnerVersion = "2.339.0"
	ghRunnerSHA256  = "f0838d46be1acab720e7d01fdb60ff7b3b5b6c763c3de9d045aadfcbbb4a1599"
	goVersion       = "1.27.5"
	goSHA256        = "174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91"
	defaultRepoURL  = "https://github.com/benascode/okd"
)

func addRunnerFlags(cmd *cobra.Command, ciSystem, ciURL *string) {
	cmd.Flags().StringVar(ciSystem, "ci", "", "CI system: github or gitlab (default: ask, github)")
	cmd.Flags().StringVar(ciURL, "url", "", "repository URL (github) or GitLab URL (gitlab)")
	_ = cmd.RegisterFlagCompletionFunc("ci", cobra.FixedCompletions([]string{"github", "gitlab"}, cobra.ShellCompDirectiveNoFileComp))
}

// pipelineKeyName is the SSH key of the CI user in the runner: root on
// the Proxmox nodes (restricted, okdctl pve trust) and on the guests
// (restricted to the runner's cluster address, OpenTofu).
const pipelineKeyName = "ansible_id_ed25519"

// runnerCtr returns the runner container (identity checked) and its CI
// user.
func (a *app) runnerCtr(ctx context.Context, s *session) (ctr, string, error) {
	g, err := a.runnerGuest(ctx, s)
	if err != nil {
		return ctr{}, "", err
	}
	if g == nil {
		return ctr{}, "", fmt.Errorf("runner container %d does not exist - run \"okdctl pve bootstrap\"", a.infra.Runner.VMID)
	}
	ct := s.ctr(g.VMID)
	for _, u := range []string{"runner", "gitlab-runner"} {
		if ok, err := ct.test(ctx, "id", u); err != nil {
			return ctr{}, "", err
		} else if ok {
			return ct, u, nil
		}
	}
	return ctr{}, "", fmt.Errorf("container %d: %w", g.VMID, errNoCIUser)
}

// errNoCIUser: the runner container lacks its CI user (an interrupted
// bootstrap).
var errNoCIUser = errors.New("no CI user (runner or gitlab-runner)")

// ensureRunner creates the runner container unless it exists; either way
// it then makes sure of the Proxmox root CA and the state database.
func (a *app) ensureRunner(ctx context.Context, s *session, ciSystem, ciURL string) error {
	g, err := a.runnerGuest(ctx, s)
	if err != nil {
		return err
	}
	if g == nil {
		return a.runRunner(ctx, s, ciSystem, ciURL)
	}
	a.info("runner container %d exists", g.VMID)
	if g.Status != "running" {
		a.step("Starting runner container %d", g.VMID)
		if err := s.api.Task(ctx, "POST", s.node, "/nodes/"+s.node+"/lxc/"+itoa(g.VMID)+"/status/start", nil); err != nil {
			return err
		}
	}
	// A container from an interrupted bootstrap: without a CI user it
	// cannot be completed in place. Other errors are reported as they are.
	ct, user, err := a.runnerCtr(ctx, s)
	if errors.Is(err, errNoCIUser) {
		return fmt.Errorf("%w - an interrupted bootstrap: check container %d (state database, dumps under /var/backups) before anything else; if it holds no state, remove it (\"pct set %d --protection 0\", pct destroy) and run bootstrap again", err, g.VMID, g.VMID)
	} else if err != nil {
		return err
	}
	key := "/home/" + user + "/.ssh/" + pipelineKeyName
	if a.ansibleKeyFile != "" {
		return fmt.Errorf("--ansible-key-file applies to a new runner only; container %d has its key", g.VMID)
	}
	if ok, err := ct.test(ctx, "test", "-f", key); err != nil {
		return err
	} else if !ok {
		if err := ct.quiet(ctx, "runuser", "-u", user, "--", "install", "-d", "-m", "0700", "/home/"+user+"/.ssh"); err != nil {
			return err
		}
		if err := ct.quiet(ctx, "runuser", "-u", user, "--", "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "ansible", "-f", key); err != nil {
			return err
		}
		a.ok("pipeline SSH key generated")
	}
	if err := a.ensureRunnerCA(ctx, s, g.VMID); err != nil {
		return err
	}
	return a.ensureStateDB(ctx, s, g.VMID)
}

func (a *app) runRunner(ctx context.Context, s *session, ciSystem, ciURL string) error {
	// Check a given key before anything is created.
	var keyPriv, keyPub []byte
	if a.ansibleKeyFile != "" {
		var err error
		if keyPriv, keyPub, err = readAnsibleKey(a.ansibleKeyFile); err != nil {
			return err
		}
	}
	if ciSystem == "" {
		ciSystem = a.prompt("CI system (github/gitlab)", "github")
	}
	var hint string
	switch ciSystem {
	case "github":
		if !a.registerRunner {
			break
		}
		if ciURL == "" {
			ciURL = a.prompt("GitHub repository URL", defaultRepoURL)
		}
		hint = "Settings > Actions > Runners > New self-hosted runner (valid for 1 hour)"
	case "gitlab":
		if !a.registerRunner {
			break
		}
		if ciURL == "" {
			ciURL = a.prompt("GitLab URL", "https://gitlab.com")
		}
		hint = "Settings > CI/CD > Runners > Create project runner (tag: okd-runner)"
	default:
		return fmt.Errorf("unknown CI system %q (github, gitlab)", ciSystem)
	}

	infra := a.infra
	r := infra.Runner
	var token string
	if a.registerRunner {
		fmt.Fprintln(a.errOut, "Token:", hint)
		var err error
		if token, err = a.secret("RUNNER_TOKEN", "Runner registration token"); err != nil {
			return err
		}
	}

	tmpl := a.lxcTemplate
	if tmpl == "" {
		var err error
		if tmpl, err = s.latestLocalTemplate(ctx, infra.Proxmox.FileStorage, infra.Templates.LXCPrefix); err != nil {
			return err
		}
	}
	keys, err := s.iacKeys(ctx)
	if err != nil {
		return err
	}

	params := url.Values{
		"vmid":         {itoa(r.VMID)},
		"ostemplate":   {tmpl},
		"hostname":     {r.Hostname},
		"memory":       {itoa(r.Memory)},
		"cores":        {itoa(r.Cores)},
		"rootfs":       {fmt.Sprintf("%s:%d", infra.Proxmox.LXCStorage, r.DiskSize)},
		"unprivileged": {"1"},
		"features":     {"nesting=1"},
		"start":        {"1"},
		"onboot":       {"1"},
		"startup":      {"order=1"},
		"tags":         {guestTag},
		// No nameserver: the container uses the DNS servers of the host.
		// State database and its dumps: Proxmox refuses to delete it
		// ("okdctl pve teardown" removes the flag first).
		"protection": {"1"},
	}
	// Only the uplink: the cluster network exists once the pipeline formed
	// the Proxmox cluster ("pve apply" adds it).
	params.Set("net0", runnerNIC(0, r.Interfaces[0]))
	if keys != "" {
		params.Set("ssh-public-keys", keys+"\n")
	}
	a.step("Creating runner container %d (%s)", r.VMID, r.Hostname)
	if err := s.api.Task(ctx, "POST", s.node, "/nodes/"+s.node+"/lxc", params); err != nil {
		return err
	}
	a.ok("container created and started")

	// Everything inside the container needs pct exec (no API): SSH, one
	// command at a time.
	ct := s.ctr(r.VMID, "DEBIAN_FRONTEND=noninteractive")
	a.step("Waiting for the network in the container")
	for i := 0; ; i++ {
		// getent exits 2 while the name does not resolve.
		err := ct.quiet(ctx, "getent", "hosts", "deb.debian.org")
		if err == nil {
			break
		} else if i == 30 {
			return fmt.Errorf("container has no network: %w", err)
		}
		time.Sleep(2 * time.Second)
	}

	a.step("Installing base packages and Go %s", goVersion)
	for _, argv := range [][]string{
		{"apt-get", "update", "-q"},
		{"apt-get", "upgrade", "-y", "-q"},
		{"apt-get", "install", "-y", "-q", "--no-install-recommends", "ca-certificates", "curl", "git", "python3", "python3-venv", "openssh-client", "sudo", "locales"},
	} {
		if err := ct.run(ctx, argv...); err != nil {
			return err
		}
	}
	if err := ct.writeFile(ctx, "/etc/locale.gen", []byte("en_US.UTF-8 UTF-8\n"), 0o644); err != nil {
		return err
	}
	goTGZ := "/tmp/go" + goVersion + ".linux-amd64.tar.gz"
	if err := fetchVerified(ctx, ct, "https://go.dev/dl/"+path.Base(goTGZ), goSHA256, goTGZ); err != nil {
		return err
	}
	for _, argv := range [][]string{
		{"locale-gen", "en_US.UTF-8"},
		{"update-locale", "LANG=en_US.UTF-8"},
		{"rm", "-rf", "/usr/local/go"},
		{"tar", "-xzf", goTGZ, "-C", "/usr/local"},
		{"rm", "-f", goTGZ},
		{"ln", "-sf", "/usr/local/go/bin/go", "/usr/local/bin/go"},
		{"ln", "-sf", "/usr/local/go/bin/gofmt", "/usr/local/bin/gofmt"},
	} {
		if err := ct.quiet(ctx, argv...); err != nil {
			return err
		}
	}

	var user string
	if ciSystem == "github" {
		user = "runner"
		a.step("Installing GitHub Actions runner %s", ghRunnerVersion)
		if ok, err := ct.test(ctx, "id", "runner"); err != nil {
			return err
		} else if !ok {
			if err := ct.quiet(ctx, "useradd", "-m", "-s", "/bin/bash", "runner"); err != nil {
				return err
			}
		}
		tgz := "/home/runner/actions-runner-linux-x64-" + ghRunnerVersion + ".tar.gz"
		if err := fetchVerified(ctx, ct, "https://github.com/actions/runner/releases/download/v"+ghRunnerVersion+"/"+path.Base(tgz), ghRunnerSHA256, tgz); err != nil {
			return err
		}
		for _, argv := range [][]string{
			{"mkdir", "-p", ghRunnerDir},
			{"tar", "-xzf", tgz, "-C", ghRunnerDir},
			{"rm", "-f", tgz},
			{"chown", "-R", "runner:runner", ghRunnerDir},
			// Vendor script of the runner release: apt packages it needs.
			{ghRunnerDir + "/bin/installdependencies.sh"},
		} {
			if err := ct.quiet(ctx, argv...); err != nil {
				return err
			}
		}
		if a.registerRunner {
			if err := configureGHRunner(ctx, ct, token, ciURL, r.Hostname); err != nil {
				return err
			}
			if err := installGHRunnerUnit(ctx, ct); err != nil {
				return err
			}
		}
	} else {
		user = "gitlab-runner"
		a.step("Installing GitLab Runner from the official repository")
		if err := ct.quiet(ctx, "install", "-d", "-m", "0755", "/etc/apt/keyrings"); err != nil {
			return err
		}
		if err := ct.quiet(ctx, "curl", "-fsSL", "--retry", "3", "-o", "/etc/apt/keyrings/gitlab-runner.asc",
			"https://packages.gitlab.com/runner/gitlab-runner/gpgkey"); err != nil {
			return err
		}
		if err := ct.writeFile(ctx, "/etc/apt/sources.list.d/gitlab-runner.sources", []byte(gitlabRunnerSources), 0o644); err != nil {
			return err
		}
		if err := ct.run(ctx, "apt-get", "update", "-q"); err != nil {
			return err
		}
		if err := ct.run(ctx, "apt-get", "install", "-y", "-q", "gitlab-runner"); err != nil {
			return err
		}
		if a.registerRunner {
			if err := ct.withSecret(ctx, token, "CI_SERVER_TOKEN", "/",
				"gitlab-runner", "register", "--non-interactive", "--url", ciURL, "--executor", "shell"); err != nil {
				return err
			}
			if err := ct.run(ctx, "gitlab-runner", "restart"); err != nil {
				return err
			}
		}
	}

	a.step("Generating the pipeline SSH key for %s", user)
	sshDir := "/home/" + user + "/.ssh"
	key := sshDir + "/" + pipelineKeyName
	if err := ct.quiet(ctx, "runuser", "-u", user, "--", "install", "-d", "-m", "0700", sshDir); err != nil {
		return err
	}
	if a.ansibleKeyFile != "" {
		// Through stdin straight into the container (never an argument
		// or log line), written as the runner user: root never writes
		// into a directory that user controls.
		for _, f := range []struct {
			path, mode string
			data       []byte
		}{{key, "0600", keyPriv}, {key + ".pub", "0644", keyPub}} {
			// cat reads the inherited descriptor: reopening /dev/stdin as
			// the runner user can be denied (pipe owned by root).
			if err := ct.input(ctx, bytes.NewReader(f.data), "runuser", "-u", user, "--", "sh", "-c",
				`umask 077 && cat > "$1.tmp" && chmod "$2" "$1.tmp" && mv -f "$1.tmp" "$1"`, "sh", f.path, f.mode); err != nil {
				return err
			}
		}
		a.ok("pipeline SSH key taken from %s", a.ansibleKeyFile)
	} else if ok, err := ct.test(ctx, "test", "-f", key); err != nil {
		return err
	} else if !ok {
		if err := ct.quiet(ctx, "runuser", "-u", user, "--", "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "ansible", "-f", key); err != nil {
			return err
		}
	}
	if err := a.ensureRunnerCA(ctx, s, r.VMID); err != nil {
		return err
	}
	if err := a.ensureStateDB(ctx, s, r.VMID); err != nil {
		return err
	}
	a.ok("%s runner deployed in container %d (%s)", ciSystem, r.VMID, r.Hostname)
	if !a.registerRunner {
		a.info("not registered: run \"okdctl pve runner-register\" (GitHub) when the pipeline should use it")
	}
	a.ok("pipeline SSH key: /home/%s/.ssh/%s", user, pipelineKeyName)
	return nil
}

// readAnsibleKey reads an unencrypted OpenSSH ed25519 private key and
// returns it with its public key line (comment "ansible").
func readAnsibleKey(path string) (priv, pub []byte, err error) {
	priv, err = os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	k, err := ssh.ParseRawPrivateKey(priv)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: not an unencrypted OpenSSH private key: %w", path, err)
	}
	var edk ed25519.PrivateKey
	switch v := k.(type) {
	case *ed25519.PrivateKey:
		edk = *v
	case ed25519.PrivateKey:
		edk = v
	default:
		return nil, nil, fmt.Errorf("%s: an ed25519 key is required", path)
	}
	sp, err := ssh.NewPublicKey(edk.Public())
	if err != nil {
		return nil, nil, err
	}
	line := bytes.TrimSpace(ssh.MarshalAuthorizedKey(sp))
	return priv, append(line, []byte(" ansible\n")...), nil
}

// latestLocalTemplate returns the newest downloaded LXC template with the
// prefix on the storage.
func (s *session) latestLocalTemplate(ctx context.Context, storage, prefix string) (string, error) {
	items, err := s.api.ListContent(ctx, s.node, storage, "vztmpl")
	if err != nil {
		return "", err
	}
	best := ""
	for _, it := range items {
		if strings.Contains(it.VolID, ":vztmpl/"+prefix+"_") && strings.Contains(it.VolID, "_amd64.") &&
			(best == "" || versionLess(best, it.VolID)) {
			best = it.VolID
		}
	}
	if best == "" {
		return "", fmt.Errorf("no %s template on storage %s - run \"okdctl pve bootstrap\" first", prefix, storage)
	}
	return best, nil
}

// runnerRegisterCommand moves the GitHub runner of an existing runner
// container to another repository (e.g. after copying the lab into a new
// repository). The container, its Ansible key and the state database stay.
func (a *app) runnerRegisterCommand() *cobra.Command {
	var repoURL string
	cmd := &cobra.Command{
		Use:   "runner-register",
		Short: "Register the existing GitHub runner container for another repository (token from $RUNNER_TOKEN or prompt)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			defer a.closeSession()
			return a.runRunnerRegister(cmd.Context(), repoURL)
		},
	}
	cmd.Flags().StringVar(&repoURL, "url", "", "repository URL (default: ask, "+defaultRepoURL+")")
	return cmd
}

func (a *app) runRunnerRegister(ctx context.Context, repoURL string) error {
	if repoURL == "" {
		repoURL = a.prompt("GitHub repository URL", defaultRepoURL)
	}
	s, err := a.session(ctx)
	if err != nil {
		return err
	}
	r := a.infra.Runner
	if g, err := a.runnerGuest(ctx, s); err != nil {
		return err
	} else if g == nil {
		return fmt.Errorf("runner container %d does not exist - run \"okdctl pve bootstrap\"", r.VMID)
	}
	fmt.Fprintln(a.errOut, "Token: Settings > Actions > Runners > New self-hosted runner (valid for 1 hour)")
	token, err := a.secret("RUNNER_TOKEN", "Runner registration token")
	if err != nil {
		return err
	}
	ct := s.ctr(r.VMID)
	a.step("Removing the current registration in container %d", r.VMID)
	// The old repository keeps an offline entry; remove it there in
	// Settings > Actions > Runners.
	if ok, err := ct.test(ctx, "test", "-x", ghRunnerDir+"/config.sh"); err != nil {
		return err
	} else if !ok {
		return fmt.Errorf("no GitHub runner in container %d", r.VMID)
	}
	// Only root-owned units are touched: nothing in the runner-writable
	// directory runs as root. A listener that does not stop must not keep
	// running next to the new one.
	if ok, err := ct.test(ctx, "test", "-e", ghRunnerUnitFile); err != nil {
		return err
	} else if ok {
		if err := ct.quiet(ctx, "systemctl", "disable", "--now", path.Base(ghRunnerUnitFile)); err != nil {
			return err
		}
	}
	units, err := ct.output(ctx, "find", "/etc/systemd/system", "-maxdepth", "1", "-name", "actions.runner.*.service", "-printf", "%f\\n")
	if err != nil {
		return err
	}
	for _, u := range strings.Fields(units) {
		if err := ct.quiet(ctx, "systemctl", "disable", "--now", u); err != nil {
			return err
		}
		if err := ct.quiet(ctx, "rm", "-f", "/etc/systemd/system/"+u); err != nil {
			return err
		}
	}
	rm := []string{"rm", "-f"}
	for _, f := range []string{".service", ".runner", ".credentials", ".credentials_rsaparams", ".runner_migrated", ".credentials_migrated"} {
		rm = append(rm, ghRunnerDir+"/"+f)
	}
	if err := ct.quiet(ctx, rm...); err != nil {
		return err
	}
	a.step("Registering for %s", repoURL)
	if err := configureGHRunner(ctx, ct, token, repoURL, r.Hostname); err != nil {
		return err
	}
	if err := a.ensureRunnerCA(ctx, s, r.VMID); err != nil {
		return err
	}
	if err := installGHRunnerUnit(ctx, ct); err != nil {
		return err
	}
	a.ok("runner %s registered for %s; remove the offline entry in the old repository", r.Hostname, repoURL)
	return nil
}

const (
	ghRunnerDir      = "/home/runner/actions-runner"
	ghRunnerUnitFile = "/etc/systemd/system/github-runner.service"
)

// ghRunnerUnit runs the runner as a root-owned unit instead of svc.sh,
// which lives in the runner-writable directory and would run as root.
const ghRunnerUnit = `[Unit]
Description=GitHub Actions runner
After=network-online.target
Wants=network-online.target

[Service]
User=runner
WorkingDirectory=` + ghRunnerDir + `
ExecStart=` + ghRunnerDir + `/runsvc.sh
KillMode=process
KillSignal=SIGTERM
TimeoutStopSec=5min
Restart=always

[Install]
WantedBy=multi-user.target
`

const gitlabRunnerSources = "Types: deb\nURIs: https://packages.gitlab.com/runner/gitlab-runner/debian/\nSuites: trixie\nComponents: main\nSigned-By: /etc/apt/keyrings/gitlab-runner.asc\n"

// configureGHRunner registers the runner as user runner; the token goes
// through stdin, never onto a command line.
func configureGHRunner(ctx context.Context, ct ctr, token, repoURL, name string) error {
	return ct.withSecret(ctx, token, "ACTIONS_RUNNER_INPUT_TOKEN", ghRunnerDir,
		"runuser", "-u", "runner", "--", "./config.sh", "--unattended", "--replace",
		"--url", repoURL, "--name", name, "--labels", "okd-runner", "--work", "_work")
}

func installGHRunnerUnit(ctx context.Context, ct ctr) error {
	// Same launcher copy svc.sh would make; done as runner, so root never
	// reads files from the runner-writable tree.
	if ok, err := ct.test(ctx, "test", "-f", ghRunnerDir+"/runsvc.sh"); err != nil {
		return err
	} else if !ok {
		if err := ct.quiet(ctx, "runuser", "-u", "runner", "--", "cp", ghRunnerDir+"/bin/runsvc.sh", ghRunnerDir+"/runsvc.sh"); err != nil {
			return err
		}
	}
	if err := ct.writeFile(ctx, ghRunnerUnitFile, []byte(ghRunnerUnit), 0o644); err != nil {
		return err
	}
	if err := ct.quiet(ctx, "systemctl", "daemon-reload"); err != nil {
		return err
	}
	return ct.quiet(ctx, "systemctl", "enable", "--now", path.Base(ghRunnerUnitFile))
}

// fetchVerified downloads url to dest in the container and checks its
// SHA-256; a mismatching file is removed.
func fetchVerified(ctx context.Context, ct ctr, url, sha256, dest string) error {
	if err := ct.quiet(ctx, "curl", "-fsSL", "--retry", "3", "-o", dest, url); err != nil {
		return err
	}
	out, err := ct.output(ctx, "sha256sum", dest)
	if err != nil {
		return err
	}
	if f := strings.Fields(out); len(f) == 0 || f[0] != sha256 {
		_ = ct.quiet(ctx, "rm", "-f", dest)
		return fmt.Errorf("%s: SHA-256 mismatch", path.Base(dest))
	}
	return nil
}

// pveRootCA is the CA that signs the API certificate of every Proxmox VE
// node of the cluster.
const pveRootCA = "/etc/pve/pve-root-ca.pem"

// ensureRunnerCA adds the Proxmox root CA to the trust store of the runner
// container, so OpenTofu verifies the API certificate.
func (a *app) ensureRunnerCA(ctx context.Context, s *session, vmid int) error {
	a.step("Trusting the Proxmox root CA in container %d", vmid)
	ca, err := s.onHost().output(ctx, "cat", pveRootCA)
	if err != nil {
		return err
	}
	if !strings.Contains(ca, "BEGIN CERTIFICATE") {
		return fmt.Errorf("%s is not a PEM certificate", pveRootCA)
	}
	ct := s.ctr(vmid)
	if err := ct.writeFile(ctx, "/usr/local/share/ca-certificates/pve-root-ca.crt", []byte(strings.TrimSpace(ca)+"\n"), 0o644); err != nil {
		return fmt.Errorf("install the Proxmox root CA: %w", err)
	}
	if err := ct.quiet(ctx, "update-ca-certificates"); err != nil {
		return err
	}
	a.ok("Proxmox root CA trusted; the API URL must use a name or address of the node certificate")
	return nil
}
