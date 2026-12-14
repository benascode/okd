package cli

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/benascode/okd/go/internal/pve"
)

// --- bootstrap (once, from the admin workstation) ----------------------------

func (a *app) bootstrapCommand() *cobra.Command {
	var ciSystem, ciURL string
	cmd := &cobra.Command{
		Use:   "bootstrap",
		Short: "Prepare node 1 for the pipeline: access, uplink network, runner with state database, trust of all nodes",
		Long: `The one step before the pipeline can run, from the admin workstation as
root on node 1 (the first of --nodes / PVE_NODES; API with root@pam or
SSH): pool, roles and IaC user; the uplink network with SNAT on node 1;
the Debian LXC template; the CI runner container (token from
$RUNNER_TOKEN or prompt) with PostgreSQL for the OpenTofu state and the
Proxmox root CA; then "pve trust" for every node. Idempotent: a rerun
finishes what an earlier run left undone.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			defer a.closeSession()
			return a.runBootstrap(cmd.Context(), ciSystem, ciURL)
		},
	}
	addRunnerFlags(cmd, &ciSystem, &ciURL)
	cmd.Flags().BoolVar(&a.registerRunner, "register", true,
		"register the CI runner (false: install it only, e.g. to run \"okdctl ci deploy\" in the container by hand; register later)")
	cmd.Flags().StringVar(&a.ansibleKeyFile, "ansible-key-file", "",
		"reuse this pipeline SSH key (OpenSSH ed25519, no passphrase) instead of generating one, e.g. after recreating the runner")
	return cmd
}

func (a *app) runBootstrap(ctx context.Context, ciSystem, ciURL string) error {
	if len(a.opts.nodes) == 0 {
		return fmt.Errorf("no Proxmox nodes: set PVE_NODES or pass --nodes (node 1 first)")
	}
	s, err := a.session(ctx)
	if err != nil {
		return err
	}
	a.info("node 1: %s (%s)", s.node, s.host)
	if err := a.ensureAccess(ctx, s); err != nil {
		return err
	}
	if err := a.ensureUplink(ctx, s); err != nil {
		return err
	}
	// The runner reaches the nodes over SSH (node 1 directly, the others
	// via SNAT with node 1's address): its rules must exist before the
	// first pipeline run - which is what would set them otherwise.
	var nodeIPs []string
	for _, n := range a.opts.nodes {
		ip, err := resolveIPv4(ctx, n)
		if err != nil {
			return err
		}
		a.mask(ip)
		nodeIPs = append(nodeIPs, ip)
	}
	// A rerun on an existing cluster never drops a live member that
	// PVE_NODES leaves out (removing a member is a separate step).
	members, err := s.api.ClusterNodes(ctx)
	if err != nil {
		return err
	}
	for _, m := range members {
		if m.IP != "" && !slices.Contains(nodeIPs, m.IP) {
			a.mask(m.IP)
			nodeIPs = append(nodeIPs, m.IP)
		}
	}
	if err := a.ensureFirewall(ctx, s, nodeIPs); err != nil {
		return err
	}
	if a.lxcTemplate, err = a.ensureLXCTemplate(ctx, s); err != nil {
		return err
	}
	if err := a.ensureRunner(ctx, s, ciSystem, ciURL); err != nil {
		return err
	}
	if err := a.trustNodes(ctx, s, a.opts.nodes); err != nil {
		return err
	}
	fmt.Fprintln(a.out, "\nNext: set the secrets of the environment (README, Configuration) and run the Deploy workflow.")
	return nil
}

// --- trust -------------------------------------------------------------------

func (a *app) trustCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "trust [ADDRESS...]",
		Short: "Let the pipeline reach nodes as root: authorize its key (restricted) and record their host keys",
		Long: `For every node (default: --nodes / PVE_NODES): authorizes the pipeline key
of the runner for root, restricted to the runner and the SNAT address of
node 1, and adds the node's host key (as verified by this connection) to
the runner's known_hosts. Run it for a node before it is added to
PVE_NODES.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			defer a.closeSession()
			s, err := a.session(cmd.Context())
			if err != nil {
				return err
			}
			if len(args) == 0 {
				args = a.opts.nodes
			}
			return a.trustNodes(cmd.Context(), s, args)
		},
	}
}

// trustNodes authorizes the pipeline key on the nodes and records their
// host keys in the runner.
func (a *app) trustNodes(ctx context.Context, s *session, addrs []string) error {
	if len(addrs) == 0 {
		return fmt.Errorf("no nodes to trust")
	}
	ct, user, err := a.runnerCtr(ctx, s)
	if err != nil {
		return err
	}
	home := "/home/" + user
	pub, err := ct.output(ctx, "cat", home+"/.ssh/"+pipelineKeyName+".pub")
	if err != nil {
		return err
	}
	// The runner reaches node 1 directly and the other nodes through the
	// SNAT of node 1 (its public address).
	node1IP, err := resolveIPv4(ctx, s.host)
	if err != nil {
		return err
	}
	line := fmt.Sprintf(`from="%s,%s" %s pipeline`, a.infra.runnerAddress(), node1IP, keyBlob(pub))
	a.step("Trusting %d node(s) for the pipeline", len(addrs))
	var known []string
	for _, addr := range addrs {
		ip, err := resolveIPv4(ctx, addr)
		if err != nil {
			return err
		}
		c, err := a.dialSSH(ctx, addr, false)
		if err != nil {
			return err
		}
		h := &pveHost{addr: addr, ip: ip, name: addr, c: c}
		err = editAuthorizedKeys(ctx, h, func(lines []string) []string { return setKeyLine(lines, line) })
		hostKey := c.HostKey()
		_ = c.Close()
		if err != nil {
			return err
		}
		names := []string{addr}
		if ip != addr {
			names = append(names, ip)
		}
		known = append(known, knownhosts.Line(names, hostKey))
		a.ok("%s: pipeline key authorized (from the runner and %s)", addr, node1IP)
	}
	kh := home + "/.ssh/known_hosts"
	cur, err := ct.output(ctx, "sh", "-c", `cat "$1" 2>/dev/null || true`, "sh", kh)
	if err != nil {
		return err
	}
	lines := strings.Split(cur, "\n")
	for _, k := range known {
		lines = setHostLine(lines, k)
	}
	content := strings.TrimSpace(strings.Join(lines, "\n")) + "\n"
	if err := ct.input(ctx, strings.NewReader(content), "runuser", "-u", user, "--", "sh", "-c",
		`umask 077 && cat > "$1.tmp" && mv -f "$1.tmp" "$1"`, "sh", kh); err != nil {
		return err
	}
	a.ok("host keys recorded in the runner")
	return nil
}

// setHostLine replaces known_hosts entries for the same host names.
func setHostLine(lines []string, line string) []string {
	hosts := strings.Fields(line)[0]
	var out []string
	for _, l := range lines {
		if f := strings.Fields(l); len(f) > 0 && f[0] != hosts {
			out = append(out, l)
		}
	}
	return append(out, line)
}

// --- apply (pipeline, or by hand) --------------------------------------------

// runPVEApply forms the Proxmox cluster from --nodes and applies access,
// admin keys, firewall, networks and the template. The deploy runs it
// first.
func (a *app) runPVEApply(ctx context.Context) error {
	if err := a.requireAdminKeys(); err != nil {
		return err
	}
	hosts, err := a.dialNodes(ctx)
	if err != nil {
		return err
	}
	defer func() {
		for _, h := range hosts {
			_ = h.c.Close()
		}
	}()
	if a.onNodes != nil {
		a.onNodes(hosts)
	}
	m, err := a.ensurePVECluster(ctx, hosts)
	if err != nil {
		return err
	}
	if a.opts.host == "" {
		a.opts.host = hosts[0].addr
	}
	a.opts.node = hosts[0].name
	s, err := a.session(ctx)
	if err != nil {
		return err
	}
	if err := a.ensureAccess(ctx, s); err != nil {
		return err
	}
	// The firewall admits the joining nodes before they join, and never
	// drops a live member (removing a member is a separate step).
	if err := a.ensureFirewall(ctx, s, memberIPs(m, hosts)); err != nil {
		return err
	}
	if err := a.joinNodes(ctx, m, hosts); err != nil {
		return err
	}
	if m, err = hosts[0].members(ctx); err != nil {
		return err
	}
	// Every member is configured (fabric, packages): it must be listed.
	for name := range m.NodeList {
		if !slices.ContainsFunc(hosts, func(h *pveHost) bool { return h.name == name }) {
			a.mask(name)
			return fmt.Errorf("cluster member %s is not in PVE_NODES - add it (removing a member is a manual step)", name)
		}
	}
	if err := a.ensureFirewall(ctx, s, memberIPs(m, hosts)); err != nil {
		return err
	}
	// The WireGuard fabric needs wireguard-tools on every node.
	a.step("wireguard-tools on every node")
	for _, h := range hosts {
		if out, err := h.run(ctx, "which", "wg"); err == nil && out != "" {
			continue
		}
		// The enterprise repositories fail without a subscription: only
		// the Debian ones are needed for this package.
		for _, argv := range [][]string{
			{"env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "update", "-q"},
			{"env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y", "-q", "--no-install-recommends", "wireguard-tools"},
		} {
			if out, err := h.run(ctx, argv...); err != nil && argv[3] != "update" {
				return fmt.Errorf("%s: wireguard-tools: %w: %s", h.name, err, out)
			}
		}
		if out, err := h.run(ctx, "which", "wg"); err != nil || out == "" {
			return fmt.Errorf("%s: wg not available after installing wireguard-tools", h.name)
		}
	}
	a.step("Administrator keys for root on all nodes")
	if err := editAuthorizedKeys(ctx, hosts[0], func(lines []string) []string {
		return reconcileAdminKeys(lines, a.opts.adminKeys)
	}); err != nil {
		return err
	}
	a.ok("%d key(s) of ADMIN_SSH_KEYS", len(a.opts.adminKeys))
	if err := a.ensureNetworks(ctx, s); err != nil {
		return err
	}
	if err := a.ensureRunnerClusterNIC(ctx, s); err != nil {
		return err
	}
	a.lxcTemplate, err = a.ensureLXCTemplate(ctx, s)
	return err
}

// ensureRunnerClusterNIC adds the cluster network to the runner once it
// exists (bootstrap creates the runner with the uplink only): Ansible
// reaches the helper and Authentik there.
func (a *app) ensureRunnerClusterNIC(ctx context.Context, s *session) error {
	r := a.infra.Runner
	g, err := a.runnerGuest(ctx, s)
	if err != nil {
		return err
	}
	if g == nil {
		return fmt.Errorf("runner container %d missing - run \"okdctl pve bootstrap\"", r.VMID)
	}
	var cfg map[string]any
	if err := s.api.Get(ctx, fmt.Sprintf("/nodes/%s/lxc/%d/config", g.Node, r.VMID), nil, &cfg); err != nil {
		return err
	}
	want := runnerNIC(1, r.Interfaces[1])
	if fmt.Sprint(cfg["net1"]) != "<nil>" && strings.Contains(fmt.Sprint(cfg["net1"]), "bridge="+clusterVNet) {
		return nil
	}
	a.step("Cluster network for the runner")
	if err := s.api.Put(ctx, fmt.Sprintf("/nodes/%s/lxc/%d/config", g.Node, r.VMID), map[string][]string{"net1": {want}}); err != nil {
		return err
	}
	a.ok("runner on %s (%s)", clusterVNet, r.Interfaces[1].IPAddress)
	return nil
}

// runnerNIC is the netN value of a runner interface.
func runnerNIC(i int, nic nic) string {
	v := fmt.Sprintf("name=eth%d,bridge=%s,ip=%s", i, nic.Bridge, nic.IPAddress)
	if nic.Gateway != "" {
		v += ",gw=" + nic.Gateway
	}
	if nic.MTU != 0 {
		v += fmt.Sprintf(",mtu=%d", nic.MTU)
	}
	return v
}

// runnerGuest returns the runner container if VMID, type, name, node and
// tag match; nil if the VMID is free. Another guest on the VMID is an
// error: nothing is ever run in or changed on it.
func (a *app) runnerGuest(ctx context.Context, s *session) (*pve.Guest, error) {
	r := a.infra.Runner
	g, err := s.api.FindGuest(ctx, r.VMID)
	if err != nil || g == nil {
		return nil, err
	}
	if g.Type != "lxc" || g.Name != r.Hostname || g.Node != s.node || !g.HasTag(guestTag) {
		return nil, fmt.Errorf("VMID %d is %s %q on %s (tags %q), not the runner %q on %s - free the VMID first",
			r.VMID, g.Type, g.Name, g.Node, g.Tags, r.Hostname, s.node)
	}
	return g, nil
}
