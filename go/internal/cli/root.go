// Package cli implements the okdctl commands.
package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"
)

// Version is set at build time (-ldflags "-X ...cli.Version=v1.2.3").
var Version = "dev"

type globalOptions struct {
	host        string
	node        string
	apiUser     string
	sshUser     string
	sshKey      string
	transport   string
	fingerprint string
	yes         bool
	network     string
	uplink      string
	fabric      string
	storage     string
	// The Proxmox cluster (deploy: secrets and variables of the same name).
	nodes        []string // PVE_NODES: node 1 first
	pveCluster   string   // PVE_CLUSTER_NAME
	adminSources []string // ADMIN_ALLOWED_SOURCES
	adminKeys    []string // ADMIN_SSH_KEYS
}

type app struct {
	opts   globalOptions
	out    io.Writer
	errOut io.Writer
	in     io.Reader
	stdin  *bufio.Reader
	infra  *layout
	sess   *session

	ansibleKeyFile string
	// onNodes receives the connected nodes of "pve apply" (deploy).
	onNodes func([]*pveHost)
	// registerRunner: bootstrap registers the CI runner (--register).
	registerRunner bool
	// lxcTemplate is the template "pve apply" made sure of (deploy).
	lxcTemplate string
}

// Execute runs the CLI and returns the process exit code.
func Execute(ctx context.Context) int {
	a := &app{out: os.Stdout, errOut: os.Stderr, in: os.Stdin}
	root := a.rootCommand()
	if err := root.ExecuteContext(ctx); err != nil {
		fmt.Fprintln(a.errOut, "Error:", err)
		return 1
	}
	return 0
}

func (a *app) rootCommand() *cobra.Command {
	home, _ := os.UserHomeDir()
	root := &cobra.Command{
		Use:   "okdctl",
		Short: "Prepare Proxmox VE for OKD and operate the installation",
		Long: `okdctl forms a Proxmox VE cluster from plain nodes and prepares it for
OKD (access, hardened firewall, WireGuard fabric and SDN networks, CI
runner with the OpenTofu state database), runs the deploy (OpenTofu and
Ansible with a short-lived API token), powers on the cluster VMs and
approves the certificate requests of the cluster nodes.

Host commands use the Proxmox API (root@pam login) or pvesh over SSH
(--transport ssh, what the pipeline uses). Steps without an API (cluster
join, commands inside containers) use SSH.`,
		Version:       Version,
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRunE: func(*cobra.Command, []string) error {
			n, err := parseNetworks(a.opts.network, a.opts.uplink, a.opts.fabric)
			if err != nil {
				return err
			}
			if a.opts.host == "" && len(a.opts.nodes) > 0 {
				a.opts.host = a.opts.nodes[0]
			}
			if a.opts.adminKeys, err = parseAdminKeys(os.Getenv("ADMIN_SSH_KEYS")); err != nil {
				return err
			}
			a.infra = newLayout(a.opts.host, n)
			a.infra.Proxmox.LXCStorage = a.opts.storage
			return nil
		},
	}
	f := root.PersistentFlags()
	f.StringSliceVar(&a.opts.nodes, "nodes", splitList(os.Getenv("PVE_NODES"), ","), "Proxmox nodes, names or addresses ($PVE_NODES); node 1 first: it runs runner, helper, Authentik and the uplink")
	f.StringVar(&a.opts.pveCluster, "pve-cluster", envOr("PVE_CLUSTER_NAME", "okd"), "name of the Proxmox cluster ($PVE_CLUSTER_NAME)")
	f.StringSliceVar(&a.opts.adminSources, "admin-sources", splitList(os.Getenv("ADMIN_ALLOWED_SOURCES"), ","), "networks allowed to reach SSH and the web UI of the nodes ($ADMIN_ALLOWED_SOURCES)")
	f.StringVar(&a.opts.host, "host", os.Getenv("PVE_HOST"), "Proxmox host for API commands ($PVE_HOST; default: node 1)")
	f.StringVar(&a.opts.node, "node", os.Getenv("PVE_NODE"), "node name of --host ($PVE_NODE; default: the only node)")
	f.StringVar(&a.opts.apiUser, "api-user", envOr("PVE_API_USER", "root@pam"), "API login user (password from $PVE_PASSWORD or prompt)")
	f.StringVar(&a.opts.sshUser, "ssh-user", "root", "SSH user on the Proxmox host")
	f.StringVar(&a.opts.sshKey, "ssh-key", filepath.Join(home, ".ssh", "iac"), "SSH private key for the Proxmox host")
	f.StringVar(&a.opts.transport, "transport", "auto", "host access: auto (API, SSH fallback), api or ssh")
	f.StringVar(&a.opts.storage, "vm-storage", envOr("VM_STORAGE", "local-lvm"), "storage for VM and container disks ($VM_STORAGE; OpenTofu variable vm_storage)")
	f.StringVar(&a.opts.fingerprint, "fingerprint", os.Getenv("PVE_FINGERPRINT"), "pin the API certificate (SHA-256); default: ask (trust on first use)")
	f.BoolVarP(&a.opts.yes, "yes", "y", false, "do not ask for confirmation")
	f.StringVar(&a.opts.network, "network", envOr("OKD_NETWORK", "10.10.10.0/24"), "cluster network ($OKD_NETWORK; same as OpenTofu okd_network)")
	f.StringVar(&a.opts.uplink, "uplink-network", envOr("OKD_UPLINK_NETWORK", "10.10.20.0/24"), "uplink network with SNAT ($OKD_UPLINK_NETWORK; same as OpenTofu uplink_network)")
	f.StringVar(&a.opts.fabric, "fabric-network", envOr("OKD_FABRIC_NETWORK", "10.255.0.0/24"), "WireGuard addresses of the Proxmox nodes ($OKD_FABRIC_NETWORK)")
	_ = root.RegisterFlagCompletionFunc("transport", cobra.FixedCompletions([]string{"auto", "api", "ssh"}, cobra.ShellCompDirectiveNoFileComp))
	_ = root.MarkPersistentFlagFilename("ssh-key")

	root.AddCommand(a.pveCommand(), a.clusterCommand(), a.ciCommand(), a.toolsCommand(), a.authCommand(), a.pkiCommand())
	return root
}

var errNotFound = errors.New("not found")

// repoRoot is the checkout that contains ansible/requirements.txt (the
// working directory or one of its parents).
func (a *app) repoRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "ansible", "requirements.txt")); err == nil {
			return dir, nil
		} else if !errors.Is(err, fs.ErrNotExist) {
			return "", err
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("ansible/requirements.txt %w (run inside the repository checkout)", errNotFound)
		}
		dir = parent
	}
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

var errAborted = errors.New("aborted")

// parseAdminKeys reads ADMIN_SSH_KEYS: one OpenSSH public key per line,
// each parsed (options are not allowed).
func parseAdminKeys(s string) ([]string, error) {
	keys := splitList(s, "\n")
	for i, k := range keys {
		pub, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(k))
		if err != nil || len(options) > 0 || len(rest) > 0 {
			return nil, fmt.Errorf("ADMIN_SSH_KEYS line %d: not one OpenSSH public key", i+1)
		}
		_ = pub
	}
	return keys, nil
}

// requireAdminKeys: steps that reconcile the admin keys never run
// without one (an unset variable would remove them all).
func (a *app) requireAdminKeys() error {
	if len(a.opts.adminKeys) == 0 {
		return errors.New("ADMIN_SSH_KEYS is empty: at least one administrator key is required")
	}
	return nil
}

func splitList(s, sep string) []string {
	var out []string
	for _, p := range strings.Split(s, sep) {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
