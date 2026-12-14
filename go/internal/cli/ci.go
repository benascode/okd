package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

func (a *app) ciCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "ci",
		Short: "Steps of the deploy jobs (GitHub Actions and GitLab CI)",
	}
	cmd.AddCommand(a.maskCommand(), a.deployCommand())
	return cmd
}

// deployEnv is the OKD part of a deploy run, read from the environment
// (CI secrets and variables); the Proxmox part comes from the global
// options (PVE_NODES, PVE_CLUSTER_NAME, ADMIN_*).
type deployEnv struct {
	BaseDomain  string
	ClusterName string
	Topology    string // sno, ha
	Workers     int    // ha: 2 or 3
	Template    string // optional LXC template volume
	// PublicAccess forwards HTTPS and the API on node 1's public address
	// to the helper - for ADMIN_ALLOWED_SOURCES only.
	PublicAccess bool
}

func readDeployEnv() (deployEnv, error) {
	e := deployEnv{
		BaseDomain:  os.Getenv("BASE_DOMAIN"),
		ClusterName: envOr("CLUSTER_NAME", "okd"),
		Topology:    envOr("OKD_TOPOLOGY", "ha"),
		Template:    os.Getenv("LXC_TEMPLATE"),
	}
	if e.BaseDomain == "" {
		return e, errors.New("not set: BASE_DOMAIN")
	}
	switch e.Topology {
	case "sno", "ha":
	default:
		return e, fmt.Errorf("OKD_TOPOLOGY %q: sno or ha", e.Topology)
	}
	switch w := envOr("OKD_WORKERS", "2"); w {
	case "2", "3":
		e.Workers = int(w[0] - '0')
	default:
		return e, fmt.Errorf("OKD_WORKERS %q: 2 or 3", w)
	}
	// Read by Ansible itself (group_vars); checked here before anything runs.
	if err := checkAdminUser(os.Getenv("OKD_ADMIN_USER"), os.Getenv("OKD_ADMIN_PASSWORD")); err != nil {
		return e, err
	}
	switch v := envOr("OKD_REMOVE_KUBEADMIN", "false"); v {
	case "true", "false":
	default:
		return e, fmt.Errorf("OKD_REMOVE_KUBEADMIN %q: true or false", v)
	}
	switch v := envOr("OKD_ETCD_SPEED", "Slower"); v {
	case "Standard", "Slower":
	default:
		return e, fmt.Errorf("OKD_ETCD_SPEED %q: Standard or Slower", v)
	}
	switch v := envOr("OKD_PUBLIC_ACCESS", "false"); v {
	case "true", "false":
		e.PublicAccess = v == "true"
	default:
		return e, fmt.Errorf("OKD_PUBLIC_ACCESS %q: true or false", v)
	}
	return e, nil
}

// adminUserName is a user name of Authentik and OKD alike.
var adminUserName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,62}$`)

// checkAdminUser checks OKD_ADMIN_USER and OKD_ADMIN_PASSWORD: the
// administrator Authentik gets on every deploy.
func checkAdminUser(user, password string) error {
	switch {
	case user == "" || password == "":
		return errors.New("not set: OKD_ADMIN_USER and OKD_ADMIN_PASSWORD (the administrator in Authentik)")
	case !adminUserName.MatchString(user):
		return fmt.Errorf("OKD_ADMIN_USER %q: lower-case letters, digits, '.', '_', '-' (2-63)", user)
	case user == "akadmin" || user == "kubeadmin" || strings.HasPrefix(user, "system"):
		return fmt.Errorf("OKD_ADMIN_USER %q is reserved", user)
	case len(password) < 16:
		return errors.New("OKD_ADMIN_PASSWORD: at least 16 characters")
	}
	return nil
}

// tfvars are the OpenTofu variables of a run (the file holds no secret).
func (a *app) tfvars(e deployEnv, nodeNames []string) ([]byte, error) {
	vars := map[string]any{
		"pve_nodes":      nodeNames,
		"topology":       e.Topology,
		"workers":        e.Workers,
		"admin_ssh_keys": a.opts.adminKeys,
		"okd_network":    a.infra.Net.Cluster.String(),
		"uplink_network": a.infra.Net.Uplink.String(),
		"vm_storage":     a.opts.storage,
	}
	// New containers use the given template or the one "pve apply" just
	// made sure of; existing ones ignore it.
	switch {
	case a.lxcTemplate != "":
		vars["lxc_template"] = a.lxcTemplate
	case e.Template != "":
		vars["lxc_template"] = e.Template
	}
	return json.MarshalIndent(vars, "", "  ")
}

// maskValues are printed as ::add-mask:: lines: the logs of a public
// repository must not show node names or addresses, the admin networks or
// the domain.
func (a *app) maskValues() []string {
	vals := slices.Clone(a.opts.nodes)
	vals = append(vals, a.opts.adminSources...)
	if d := os.Getenv("BASE_DOMAIN"); d != "" {
		vals = append(vals, d)
	}
	return vals
}

// mask registers values with GitHub Actions (no-op elsewhere) as soon as
// they are known.
func (a *app) mask(values ...string) {
	if os.Getenv("GITHUB_ACTIONS") != "true" {
		return
	}
	for _, v := range values {
		if v != "" {
			fmt.Fprintf(a.out, "::add-mask::%s\n", v)
		}
	}
}

func (a *app) maskCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "mask",
		Short: "Print ::add-mask:: lines for node addresses, admin networks and domain (GitHub Actions)",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			for _, v := range a.maskValues() {
				fmt.Fprintf(a.out, "::add-mask::%s\n", v)
			}
			return nil
		},
	}
}

func (a *app) deployCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "deploy plan|apply|destroy",
		Short: "Run the whole deploy: Proxmox cluster, OpenTofu, Ansible, OKD",
		Long: `apply    forms and hardens the Proxmox cluster ("pve apply" and the
         playbook pve.yml), creates a short-lived API token, applies
         OpenTofu (helper, Authentik, cluster VMs), configures helper and
         Authentik and - for a new cluster - installs OKD (sno: one node;
         ha: bootstrap node, three control plane nodes, workers); then
         Longhorn, KubeVirt and the Authentik login. On an installed
         cluster it only applies what changed; a removed worker is
         drained and deleted from the cluster first.
plan     shows the OpenTofu changes (the Proxmox cluster must exist).
destroy  removes the guests OpenTofu created; the Proxmox cluster stays.

Reads PVE_NODES, ADMIN_ALLOWED_SOURCES, ADMIN_SSH_KEYS, BASE_DOMAIN and
optionally PVE_CLUSTER_NAME, CLUSTER_NAME, OKD_TOPOLOGY, OKD_WORKERS, OKD_PUBLIC_ACCESS, OKD_ETCD_SPEED,
OKD_ADMIN_USER, OKD_ADMIN_PASSWORD, OKD_ADMIN_EMAIL, OKD_REMOVE_KUBEADMIN,
CLOUDFLARE_API_TOKEN,
OKD_NETWORK, OKD_UPLINK_NETWORK, VM_STORAGE, LXC_TEMPLATE; OpenTofu needs
TF_VAR_state_passphrase and PG_CONN_STR. Runs on the runner as its CI
user (pipeline SSH key ~/.ssh/` + pipelineKeyName + `); needs tofu,
ansible-playbook, ansible-galaxy in PATH and $OKDCTL (this binary,
static) for the helper.`,
		Args:      cobra.ExactArgs(1),
		ValidArgs: []string{"plan", "apply", "destroy"},
		RunE: func(cmd *cobra.Command, args []string) error {
			defer a.closeSession()
			return a.runDeploy(cmd.Context(), args[0])
		},
	}
}

// runner executes the external tools; replaced in tests.
type runner interface {
	Run(ctx context.Context, dir string, env []string, name string, args ...string) ([]byte, error)
}

type execRunner struct{ a *app }

func (r execRunner) Run(ctx context.Context, dir string, env []string, name string, args ...string) ([]byte, error) {
	fmt.Fprintf(r.a.out, "\n$ %s %s\n", name, strings.Join(args, " "))
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	if name == "tofu" && len(args) > 2 && slices.Contains([]string{"output", "state", "show"}, args[1]) {
		// Captured, not streamed; stderr also goes into the error.
		var stderr strings.Builder
		cmd.Stderr = io.MultiWriter(r.a.errOut, &stderr)
		out, err := cmd.Output()
		if err != nil {
			return out, fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
		}
		return out, nil
	}
	cmd.Stderr = r.a.errOut
	cmd.Stdout = r.a.out
	return nil, cmd.Run()
}

// noState is how "tofu state list" reports a backend without state yet.
const noState = "No state file was found"

// runTokenLifetime bounds a run; the token is deleted at the end anyway.
const runTokenLifetime = 6 * time.Hour

func (a *app) runDeploy(ctx context.Context, action string) error {
	switch action {
	case "plan", "apply", "destroy":
	default:
		return fmt.Errorf("unknown action %q (plan, apply, destroy)", action)
	}
	e, err := readDeployEnv()
	if err != nil {
		return err
	}
	okdctl := os.Getenv("OKDCTL")
	if okdctl == "" {
		return errors.New("OKDCTL must name the static okdctl binary (it is copied to the helper)")
	}
	root, err := a.repoRoot()
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp("", "okd-deploy-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)

	// The Proxmox cluster: formed and configured on apply, only read
	// otherwise. Before anything changes: the installed cluster keeps its
	// identity.
	r := execRunner{a}
	if action == "apply" {
		if err := preflight(ctx, r, root, tmp, e, a.infra.Net.Cluster.String(), a.infra.Net.Uplink.String()); err != nil {
			return err
		}
	}
	var names []string
	if action == "apply" {
		if names, err = a.pveApply(ctx); err != nil {
			return err
		}
		if err := a.hardenNodes(ctx, r, root, e.PublicAccess); err != nil {
			return err
		}
	} else if names, err = a.nodeNames(ctx); err != nil {
		return err
	}

	s, err := a.session(ctx)
	if err != nil {
		return err
	}
	if err := a.checkManagedVMIDs(ctx, s); err != nil {
		return err
	}
	a.step("Short-lived API token for this run")
	tok, tokName, err := s.api.CreateRunToken(ctx, iacUser, runTokenPrefix, runTokenLifetime, iacGrants(a.opts.storage))
	if err != nil {
		return err
	}
	defer func() {
		if err := s.api.DeleteToken(context.WithoutCancel(ctx), iacUser, tokName); err != nil {
			a.warn("run token %s not deleted (%v); it expires by itself", tokName, err)
		}
	}()
	a.ok("token %s (expires in %s)", tokName, runTokenLifetime)
	apiURL := fmt.Sprintf("https://%s:8006/api2/json", a.opts.host)
	env := []string{
		"TF_VAR_pm_api_url=" + apiURL, "TF_VAR_pm_api_token_id=" + tok.ID, "TF_VAR_pm_api_token_secret=" + tok.Secret,
		"PM_API_URL=" + apiURL, "PM_API_TOKEN_ID=" + tok.ID, "PM_API_TOKEN_SECRET=" + tok.Secret,
	}

	vars, err := a.tfvars(e, names)
	if err != nil {
		return err
	}
	varFile := filepath.Join(tmp, "run.tfvars.json")
	if err := os.WriteFile(varFile, vars, 0o600); err != nil {
		return err
	}
	return deploy(ctx, r, deployPaths{
		root: root, varFile: varFile, stateFile: filepath.Join(tmp, "okd-state"), plan: filepath.Join(tmp, "tfplan"),
		okdctl: okdctl, env: env, ha: e.Topology == "ha",
	}, action, func(ctx context.Context) error { return a.ensureAuthentikKeyctl(ctx, s) })
}

// checkManagedVMIDs refuses a run token while a guest it would cover -
// at a reserved VMID or anywhere in the pool - is not the one this
// deployment creates there.
func (a *app) checkManagedVMIDs(ctx context.Context, s *session) error {
	pooled, err := s.api.PoolGuests(ctx, guestPool)
	if err != nil {
		return err
	}
	// OpenTofu puts only guests into the pool: anything else would be
	// covered by the run token's pool grant.
	if other, err := s.api.PoolOtherMembers(ctx, guestPool); err != nil {
		return err
	} else if len(other) > 0 {
		return fmt.Errorf("pool %s holds %s - only guests of this deployment belong there; move them out first", guestPool, strings.Join(other, ", "))
	}
	all, err := s.api.Guests(ctx)
	if err != nil {
		return err
	}
	for _, g := range all {
		if !slices.Contains(managedVMIDs, g.VMID) && !slices.Contains(pooled, g.VMID) {
			continue
		}
		if !isManaged(g) {
			return fmt.Errorf("%s %d (%q) is in pool %s or at a reserved VMID but not a guest of this deployment - move or free it first", g.Type, g.VMID, g.Name, guestPool)
		}
		// OpenTofu does not see the pool of a VM (ignore_changes):
		// a guest of ours outside the pool is checked here instead.
		if !slices.Contains(pooled, g.VMID) {
			return fmt.Errorf("%s %d (%q) is not in pool %s - put it back (pvesh set /pools/%s --vms %d) or free the VMID first", g.Type, g.VMID, g.Name, guestPool, guestPool, g.VMID)
		}
	}
	return nil
}

// preflight runs playbooks/preflight.yml against the helper of the last
// run (no state yet: nothing to check) with the values of this run.
func preflight(ctx context.Context, r runner, root, tmp string, e deployEnv, okdNetwork, uplinkNetwork string) error {
	tofuDir := "-chdir=" + filepath.Join(root, "tofu")
	if _, err := r.Run(ctx, root, nil, "tofu", tofuDir, "init", "-input=false", "-lockfile=readonly"); err != nil {
		return err
	}
	// Nothing deployed yet: nothing to compare. A state without the
	// inventory output is an error, never a skip.
	if list, err := r.Run(ctx, root, nil, "tofu", tofuDir, "state", "list"); err != nil && !strings.Contains(err.Error(), noState) {
		return err
	} else if !strings.Contains(string(list), "proxmox_virtual_environment_container.helper") {
		return nil
	}
	inv, err := r.Run(ctx, root, nil, "tofu", tofuDir, "output", "-raw", "ansible_inventory")
	if err != nil {
		return err
	}
	ansibleDir := filepath.Join(root, "ansible")
	if err := os.WriteFile(filepath.Join(ansibleDir, "inventory", "hosts.yml"), inv, 0o600); err != nil {
		return err
	}
	vars, err := json.Marshal(map[string]string{
		"topology": e.Topology, "cluster_name": e.ClusterName, "base_domain": e.BaseDomain,
		"okd_network": okdNetwork, "uplink_network": uplinkNetwork,
	})
	if err != nil {
		return err
	}
	file := filepath.Join(tmp, "preflight.json")
	if err := os.WriteFile(file, vars, 0o600); err != nil {
		return err
	}
	if err := galaxy(ctx, r, ansibleDir); err != nil {
		return err
	}
	_, err = r.Run(ctx, ansibleDir, nil, "ansible-playbook", "-i", "inventory/hosts.yml", "playbooks/preflight.yml", "-e", "@"+file)
	return err
}

// pveApply runs "pve apply" and returns the node names in PVE_NODES order.
func (a *app) pveApply(ctx context.Context) ([]string, error) {
	var names []string
	a.onNodes = func(hosts []*pveHost) {
		for _, h := range hosts {
			names = append(names, h.name)
		}
	}
	defer func() { a.onNodes = nil }()
	return names, a.runPVEApply(ctx)
}

// nodeNames reads the node names (plan, destroy: nothing is changed) and
// checks that they form the cluster.
func (a *app) nodeNames(ctx context.Context) ([]string, error) {
	hosts, err := a.dialNodes(ctx)
	if err != nil {
		return nil, err
	}
	defer func() {
		for _, h := range hosts {
			_ = h.c.Close()
		}
	}()
	m, err := hosts[0].members(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w (is the Proxmox cluster formed? run the deploy with apply)", err)
	}
	if m.Cluster.Name != a.opts.pveCluster {
		return nil, fmt.Errorf("%s is in cluster %q, PVE_CLUSTER_NAME is %q", hosts[0].name, m.Cluster.Name, a.opts.pveCluster)
	}
	var names []string
	for _, h := range hosts {
		if _, ok := m.NodeList[h.name]; !ok {
			return nil, fmt.Errorf("%s is not a member of the cluster yet - run the deploy with apply", h.name)
		}
		names = append(names, h.name)
	}
	if a.opts.host == "" {
		a.opts.host = hosts[0].addr
	}
	a.opts.node = hosts[0].name
	return names, nil
}

// hardenNodes runs the playbook pve.yml on the Proxmox nodes (inventory
// written here: node addresses are no repository content). With public
// access, node 1 forwards HTTPS and the API from the admin networks to
// the helper; without, no node forwards anything.
func (a *app) hardenNodes(ctx context.Context, r runner, root string, publicAccess bool) error {
	ansibleDir := filepath.Join(root, "ansible")
	if err := galaxy(ctx, r, ansibleDir); err != nil {
		return err
	}
	hosts := map[string]any{}
	for _, n := range a.opts.nodes {
		hosts[n] = map[string]any{}
	}
	inv := map[string]any{"all": map[string]any{
		"vars": map[string]any{
			"ansible_user":                 "root",
			"ansible_ssh_private_key_file": a.opts.sshKey,
			// Host keys recorded by "okdctl pve trust".
			"ansible_ssh_common_args": "-o StrictHostKeyChecking=yes",
			// fail2ban never bans the admins, the nodes or the runner.
			"pve_host_trusted":       a.trustedSources(ctx),
			"pve_host_public_access": publicAccess,
			"pve_host_public_node":   a.opts.nodes[0],
			"pve_host_public_target": a.infra.helperAddress(),
			"pve_host_admin_sources": a.opts.adminSources,
		},
		"children": map[string]any{"pve": map[string]any{"hosts": hosts}},
	}}
	data, err := json.MarshalIndent(inv, "", "  ")
	if err != nil {
		return err
	}
	file := filepath.Join(ansibleDir, "inventory", "pve.yml")
	if err := os.WriteFile(file, append([]byte("# Generated by okdctl ci deploy - do not edit.\n"), data...), 0o600); err != nil {
		return err
	}
	_, err = r.Run(ctx, ansibleDir, nil, "ansible-playbook", "-i", "inventory/pve.yml", "playbooks/pve.yml")
	return err
}

// trustedSources are the admin networks, the nodes and the runner.
func (a *app) trustedSources(ctx context.Context) []string {
	out := slices.Clone(a.opts.adminSources)
	for _, n := range a.opts.nodes {
		if ip, err := resolveIPv4(ctx, n); err == nil {
			out = append(out, ip)
		}
	}
	return append(out, a.infra.runnerAddress())
}

// galaxy installs the pinned collections; Galaxy answers with 5xx now
// and then, so it is tried three times.
func galaxy(ctx context.Context, r runner, ansibleDir string) error {
	var err error
	for attempt := 1; attempt <= 3; attempt++ {
		if _, err = r.Run(ctx, ansibleDir, nil, "ansible-galaxy", "collection", "install", "-r", "requirements.yml", "-p", ".collections"); err == nil {
			return nil
		}
		if attempt < 3 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(attempt) * 30 * time.Second):
			}
		}
	}
	return err
}

// ensureAuthentikKeyctl gives the Authentik container the keyctl feature
// Docker needs; only root@pam may set it (the run token cannot).
func (a *app) ensureAuthentikKeyctl(ctx context.Context, s *session) error {
	const vmid = authentikVMID
	h := s.onHost()
	conf, err := h.output(ctx, "pct", "config", itoa(vmid))
	if err != nil {
		return err
	}
	if strings.Contains(conf, "keyctl=1") {
		return nil
	}
	a.step("keyctl for the Authentik container %d (Docker)", vmid)
	if err := h.quiet(ctx, "pct", "set", itoa(vmid), "--features", "nesting=1,keyctl=1"); err != nil {
		return err
	}
	if running, err := h.test(ctx, "sh", "-c", `pct status "$1" | grep -q running`, "sh", itoa(vmid)); err != nil {
		return err
	} else if running {
		if err := h.quiet(ctx, "pct", "reboot", itoa(vmid)); err != nil {
			return err
		}
	}
	a.ok("keyctl set")
	return nil
}

type deployPaths struct {
	root, varFile, stateFile, plan, okdctl string
	env                                    []string // run token for OpenTofu and okdctl cluster start
	ha                                     bool     // topology with a temporary bootstrap node
}

// bootstrapResource is the bootstrap node in the OpenTofu state.
const (
	bootstrapName     = "okd-bootstrap"
	bootstrapResource = `proxmox_virtual_environment_vm.node["` + bootstrapName + `"]`
)

// deploy is the OpenTofu and Ansible sequence of a run; every step stops
// it on failure. afterApply runs after the first OpenTofu apply.
func deploy(ctx context.Context, r runner, p deployPaths, action string, afterApply func(context.Context) error) error {
	tofuDir := "-chdir=" + filepath.Join(p.root, "tofu")
	ansibleDir := filepath.Join(p.root, "ansible")
	tofuOut := func(args ...string) ([]byte, error) {
		return r.Run(ctx, p.root, p.env, "tofu", append([]string{tofuDir}, args...)...)
	}
	tofu := func(args ...string) error {
		_, err := tofuOut(args...)
		return err
	}
	playbook := func(name string, extra ...string) error {
		args := append([]string{"-i", "inventory/hosts.yml", "playbooks/" + name}, extra...)
		_, err := r.Run(ctx, ansibleDir, []string{"OKD_STATE_FILE=" + p.stateFile}, "ansible-playbook", args...)
		return err
	}
	// checkedApply plans, refuses destructive changes (leavingNodes) and
	// applies exactly that plan. Bootstrap passes allow no leaving worker:
	// they only add or remove the bootstrap node.
	checkedApply := func(bootstrap bool) error {
		if err := tofu("plan", "-input=false", "-var-file="+p.varFile, fmt.Sprintf("-var=bootstrap=%t", bootstrap), "-out="+p.plan); err != nil {
			return err
		}
		shown, err := tofuOut("show", "-json", p.plan)
		if err != nil {
			return err
		}
		if leaving, err := leavingNodes(shown); err != nil {
			return err
		} else if len(leaving) > 0 {
			return fmt.Errorf("the bootstrap pass would remove %s - stopped", strings.Join(leaving, ", "))
		}
		return tofu("apply", "-input=false", p.plan)
	}
	apply := checkedApply

	if err := tofu("init", "-input=false", "-lockfile=readonly"); err != nil {
		return err
	}
	// A run that stopped during the bootstrap left the bootstrap node in
	// the state: keep it (bootstrap=true) until the installer confirmed the
	// bootstrap, instead of removing it with the first apply.
	listed, err := tofuOut("state", "list")
	if err != nil && !strings.Contains(err.Error(), noState) {
		return err
	}
	hasBootstrap := slices.Contains(strings.Fields(string(listed)), bootstrapResource)
	bootstrapVar := fmt.Sprintf("-var=bootstrap=%t", hasBootstrap)

	switch action {
	case "plan":
		return tofu("plan", "-input=false", "-var-file="+p.varFile, bootstrapVar)
	case "destroy":
		return tofu("destroy", "-auto-approve", "-input=false", "-var-file="+p.varFile, bootstrapVar)
	}

	if err := galaxy(ctx, r, ansibleDir); err != nil {
		return err
	}
	if err := tofu("plan", "-input=false", "-var-file="+p.varFile, bootstrapVar, "-out="+p.plan); err != nil {
		return err
	}
	// Nodes leaving an installed cluster are drained and deleted there
	// first (with the inventory of the last run); control plane nodes are
	// never removed or replaced by a run.
	shown, err := tofuOut("show", "-json", p.plan)
	if err != nil {
		return err
	}
	leaving, err := leavingNodes(shown)
	if err != nil {
		return err
	}
	if len(leaving) > 0 {
		inv, err := tofuOut("output", "-raw", "ansible_inventory")
		if err != nil {
			return fmt.Errorf("inventory of the last run for draining %s: %w", strings.Join(leaving, ", "), err)
		}
		if err := os.WriteFile(filepath.Join(ansibleDir, "inventory", "hosts.yml"), inv, 0o600); err != nil {
			return err
		}
		extra, _ := json.Marshal(map[string]any{"decommission": leaving})
		if err := playbook("decommission.yml", "-e", string(extra)); err != nil {
			return err
		}
	}
	if err := tofu("apply", "-input=false", p.plan); err != nil {
		return err
	}
	if afterApply != nil {
		if err := afterApply(ctx); err != nil {
			return err
		}
	}
	if err := playbook("site.yml"); err != nil {
		return err
	}
	state, err := os.ReadFile(p.stateFile)
	if err != nil {
		return fmt.Errorf("installation state from site.yml: %w", err)
	}
	phase := strings.TrimSpace(string(state)) // new, bootstrapped, installed

	start := func() error {
		out, err := tofuOut("output", "-json", "cluster_vms")
		if err != nil {
			return err
		}
		vms := filepath.Join(filepath.Dir(p.varFile), "cluster_vms.json")
		if err := os.WriteFile(vms, out, 0o600); err != nil {
			return err
		}
		_, err = r.Run(ctx, p.root, p.env, p.okdctl, "cluster", "start", "--vms", vms)
		return err
	}
	removeBootstrap := func() error {
		if err := apply(false); err != nil {
			return err
		}
		return playbook("site.yml")
	}
	switch phase {
	case "new":
		// The bootstrap node (ha) exists only until the installer
		// confirmed the bootstrap (marker on the helper); sno bootstraps
		// in place.
		if p.ha && !hasBootstrap {
			if err := apply(true); err != nil {
				return err
			}
			if err := playbook("site.yml"); err != nil {
				return err
			}
		}
		if err := start(); err != nil {
			return err
		}
		if err := playbook("install.yml", "-e", "okd_phase=bootstrap"); err != nil {
			return err
		}
		if p.ha {
			if err := removeBootstrap(); err != nil {
				return err
			}
		}
	case "bootstrapped", "installed":
		if hasBootstrap {
			if err := removeBootstrap(); err != nil {
				return err
			}
		}
		if err := start(); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unknown installation state %q from site.yml", phase)
	}
	if err := playbook("install.yml", "-e", "okd_phase=finish"); err != nil {
		return err
	}
	return playbook("post-install.yml")
}

// leavingNodes returns the workers a plan deletes or replaces; it refuses
// a plan that deletes or replaces a control plane node.
func leavingNodes(planJSON []byte) ([]string, error) {
	var plan struct {
		ResourceChanges []struct {
			Address string `json:"address"`
			Type    string `json:"type"`
			Index   any    `json:"index"`
			Change  struct {
				Actions []string `json:"actions"`
				Before  *struct {
					Name string `json:"name"`
				} `json:"before"`
			} `json:"change"`
		} `json:"resource_changes"`
	}
	if err := json.Unmarshal(planJSON, &plan); err != nil {
		return nil, fmt.Errorf("plan JSON: %w", err)
	}
	var leaving []string
	for _, rc := range plan.ResourceChanges {
		// Helper (CA, installer state) and Authentik (its database) are
		// never replaced by a deploy.
		if rc.Type == "proxmox_virtual_environment_container" && slices.Contains(rc.Change.Actions, "delete") {
			return nil, fmt.Errorf("the plan deletes or replaces container %s: it holds state (CA, installer, Authentik database) - not done by a deploy", rc.Address)
		}
		name, _ := rc.Index.(string)
		if rc.Type != "proxmox_virtual_environment_vm" || !slices.Contains(rc.Change.Actions, "delete") {
			continue
		}
		// The VM that goes is the one in the state: its name must be the
		// one of its key (a moved or imported state is not trusted).
		if rc.Change.Before == nil || rc.Change.Before.Name != name {
			return nil, fmt.Errorf("the plan deletes %s whose VM is not named %q in the state: not done by a deploy", rc.Address, name)
		}
		switch {
		case strings.HasPrefix(name, masterPrefix):
			return nil, fmt.Errorf("the plan deletes or replaces control plane node %s: not done by a deploy (a topology change needs destroy and apply)", name)
		case strings.HasPrefix(name, workerPrefix):
			leaving = append(leaving, name)
		case name == bootstrapName:
		default:
			return nil, fmt.Errorf("the plan deletes or replaces VM %s that is not a node of this layout: not done by a deploy (destroy and apply)", name)
		}
	}
	return leaving, nil
}
