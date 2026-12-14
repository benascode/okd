package cli

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/benascode/okd/go/internal/pve"
)

const (
	iacUser   = "okd-iac@pve"
	iacRole   = "OKDIaC"
	auditRole = "OKDAudit"
	// runTokenPrefix names the short-lived token of a deploy run.
	runTokenPrefix = "run-"
	// guestPool holds the guests OpenTofu creates.
	guestPool = "okd"
)

// managedVMIDs are the guests OpenTofu may create (tofu/locals.tf,
// helper.tf, authentik.tf): the run token gets its rights on exactly these
// IDs (tags and options are checked on /vms/<id> before a new guest is in
// the pool), never on the runner or other guests.
var managedVMIDs = []int{10010, 10012, 10020, 10021, 10022, 10023, 10031, 10032, 10033}

// Names of the OKD nodes (tofu/locals.tf): okd-master-01, okd-worker-01.
const (
	masterPrefix = "okd-master-"
	workerPrefix = "okd-worker-"
)

// managedGuest returns type and name of the guest OpenTofu creates at
// vmid (tofu/locals.tf, helper.tf, authentik.tf).
func managedGuest(vmid int) (typ, name string, ok bool) {
	switch {
	case vmid == helperVMID:
		return "lxc", helperHostname, true
	case vmid == authentikVMID:
		return "lxc", authHostname, true
	case vmid == 10020:
		return "qemu", bootstrapName, true
	case vmid >= 10021 && vmid <= 10023:
		return "qemu", fmt.Sprintf("%s%02d", masterPrefix, vmid-10020), true
	case vmid >= 10031 && vmid <= 10033:
		return "qemu", fmt.Sprintf("%s%02d", workerPrefix, vmid-10030), true
	}
	return "", "", false
}

// isManaged: the guest is the one this deployment creates at its VMID.
func isManaged(g pve.Guest) bool {
	typ, name, ok := managedGuest(g.VMID)
	return ok && g.Type == typ && g.Name == name && g.HasTag(guestTag)
}

func (a *app) pveCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "pve",
		Short: "Prepare and operate the Proxmox VE cluster",
	}
	cmd.AddCommand(
		a.bootstrapCommand(),
		a.trustCommand(),
		a.simple("apply", "Form the Proxmox cluster and apply access, firewall, SDN networks and the LXC template (what the deploy does first)", a.runPVEApply),
		a.runnerRegisterCommand(),
		a.teardownCommand(),
	)
	return cmd
}

func (a *app) simple(use, short string, run func(ctx context.Context) error) *cobra.Command {
	return &cobra.Command{
		Use:   use,
		Short: short,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			defer a.closeSession()
			return run(cmd.Context())
		},
	}
}

func (a *app) closeSession() {
	if a.sess != nil {
		a.sess.Close()
		a.sess = nil
	}
}

// --- access ------------------------------------------------------------------

// iacGrants are the ACLs of the IaC user and of every run token: read
// everywhere, change only the managed guests (by VMID and in the pool),
// allocate disks on the VM storage, use the cluster's SDN zones.
func iacGrants(storage string) []pve.Grant {
	g := []pve.Grant{
		{Path: "/", Role: auditRole},
		{Path: "/pool/" + guestPool, Role: iacRole},
		{Path: "/storage/" + storage, Role: iacRole},
		{Path: "/sdn/zones/" + clusterZone, Role: iacRole},
		{Path: "/sdn/zones/" + uplinkZone, Role: iacRole},
	}
	for _, id := range managedVMIDs {
		g = append(g, pve.Grant{Path: "/vms/" + itoa(id), Role: iacRole})
	}
	return g
}

// ensureAccess creates the pool, the roles and the IaC user (no long-lived
// token: every deploy run creates its own, see runToken).
func (a *app) ensureAccess(ctx context.Context, s *session) error {
	a.step("Pool %s, roles %s/%s and user %s", guestPool, iacRole, auditRole, iacUser)
	if created, err := s.api.EnsurePool(ctx, guestPool, "OKD cluster guests (OpenTofu)"); err != nil {
		return err
	} else if created {
		a.ok("pool %s created", guestPool)
	}
	if err := s.api.EnsureRole(ctx, iacRole, pve.IaCPrivileges); err != nil {
		return err
	}
	if err := s.api.EnsureRole(ctx, auditRole, pve.AuditPrivileges); err != nil {
		return err
	}
	if err := s.api.EnsureUser(ctx, iacUser, iacGrants(a.opts.storage)); err != nil {
		return err
	}
	a.ok("access configured")
	return nil
}

// --- network -----------------------------------------------------------------

// ensureUplink creates the uplink zone with SNAT on node 1 only: enough
// for the runner before the Proxmox cluster exists (okdctl pve bootstrap).
func (a *app) ensureUplink(ctx context.Context, s *session) error {
	a.step("Uplink network %s on %s", uplinkVNet, s.node)
	changed, err := a.ensureSDNObjects(ctx, s, false, nil)
	if err != nil {
		return err
	}
	return a.applySDNIfPending(ctx, s, changed)
}

// ensureNetworks creates the WireGuard fabric between all nodes, the VXLAN
// cluster network inside it and the uplink on node 1.
func (a *app) ensureNetworks(ctx context.Context, s *session) error {
	nodes, err := s.api.ClusterNodes(ctx)
	if err != nil {
		return err
	}
	a.step("WireGuard fabric %s between %d node(s)", fabricID, len(nodes))
	addrs, fabricChanged, err := a.ensureFabric(ctx, s, nodes)
	if err != nil {
		return err
	}
	// The fabric must be up before the VXLAN zone is applied: Proxmox
	// picks the VXLAN source address from the existing interfaces.
	// Applied when this run changed it or anything is pending (also left
	// by an earlier run that stopped before its apply).
	a.step("Applying the fabric on all nodes")
	if err := a.applySDNIfPending(ctx, s, fabricChanged); err != nil {
		return err
	}

	a.step("SDN zones and VNets")
	changed, err := a.ensureSDNObjects(ctx, s, true, addrs)
	if err != nil {
		return err
	}
	return a.applySDNIfPending(ctx, s, changed)
}

// ensureSDNObjects creates or updates the uplink zone (and with cluster
// the VXLAN zone over the fabric addresses) and reports changes.
func (a *app) ensureSDNObjects(ctx context.Context, s *session, cluster bool, fabricAddrs []string) (bool, error) {
	type obj struct {
		parent, idKey, id string
		settings          url.Values
	}
	objs := []obj{
		{"/cluster/sdn/zones", "zone", uplinkZone, url.Values{
			"type": {"simple"}, "nodes": {s.node},
		}},
		{"/cluster/sdn/vnets", "vnet", uplinkVNet, url.Values{
			"zone": {uplinkZone}, "alias": {"OKD uplink with SNAT"},
		}},
	}
	if cluster {
		objs = append(objs,
			obj{"/cluster/sdn/zones", "zone", clusterZone, url.Values{
				"type": {"vxlan"}, "peers": {strings.Join(fabricAddrs, ",")}, "mtu": {itoa(clusterMTU)},
			}},
			obj{"/cluster/sdn/vnets", "vnet", clusterVNet, url.Values{
				"zone": {clusterZone}, "tag": {itoa(clusterTag)}, "alias": {"OKD cluster network"},
			}},
		)
	}
	anyChanged := false
	for _, o := range objs {
		changed, err := s.api.SDNEnsure(ctx, o.parent, o.idKey, o.id, o.settings)
		if err != nil {
			return false, fmt.Errorf("%s %s: %w", o.idKey, o.id, err)
		}
		anyChanged = anyChanged || changed
		a.report1(changed, "%s %s", o.idKey, o.id)
	}
	up := a.infra.Net.Uplink
	gw := host(up, offsetGateway).String()
	changed, err := s.api.EnsureSubnet(ctx, uplinkVNet, uplinkZone, up.String(), url.Values{
		"gateway": {gw}, "snat": {"1"},
	})
	if err != nil {
		return false, fmt.Errorf("subnet %s: %w", up, err)
	}
	a.report1(changed, "subnet %s (gateway %s, SNAT)", up, gw)
	return anyChanged || changed, nil
}

func (a *app) applySDNIfPending(ctx context.Context, s *session, anyChanged bool) error {
	pending, err := s.api.SDNPending(ctx)
	if err != nil {
		return err
	}
	if !pending && !anyChanged {
		a.info("SDN configuration already applied")
		return nil
	}
	a.step("Applying the SDN configuration on all nodes")
	if err := s.api.ApplySDN(ctx); err != nil {
		return err
	}
	a.ok("applied")
	return nil
}

// checkFabricNetwork refuses an OKD_FABRIC_NETWORK that does not hold the
// addresses of the existing fabric: existing interfaces would not follow
// it, and the firewall (VXLAN rule, local_network) would cut them off.
// It returns the fabric nodes (nil without a fabric).
func (a *app) checkFabricNetwork(ctx context.Context, s *session) ([]pve.WireGuardNode, error) {
	if exists, err := s.api.FabricExists(ctx, fabricID); err != nil || !exists {
		return nil, err
	}
	have, err := s.api.WireGuardNodes(ctx, fabricID)
	if err != nil {
		return nil, err
	}
	for _, n := range have {
		for _, i := range n.Interfaces {
			addr := strings.Split(pve.IfaceAddress(i), "/")[0]
			if ip, err := netip.ParseAddr(addr); err == nil && !a.infra.Net.Fabric.Contains(ip) {
				return nil, fmt.Errorf("fabric node %s has %s outside OKD_FABRIC_NETWORK %s - changing the fabric network needs a teardown", n.NodeID, addr, a.infra.Net.Fabric)
			}
		}
	}
	return have, nil
}

// ensureFabric creates the fabric and one node entry per cluster node and
// connects every node with all others. It returns the fabric addresses
// and whether it changed anything.
func (a *app) ensureFabric(ctx context.Context, s *session, nodes []pve.ClusterNode) ([]string, bool, error) {
	exists, err := s.api.FabricExists(ctx, fabricID)
	if err != nil {
		return nil, false, err
	}
	changed := false
	if !exists {
		if err := s.api.CreateWireGuardFabric(ctx, fabricID, 25); err != nil {
			return nil, false, err
		}
		a.ok("fabric %s created", fabricID)
		changed = true
	}
	have, err := a.checkFabricNetwork(ctx, s)
	if err != nil {
		return nil, false, err
	}
	used := map[string]bool{}
	for _, n := range have {
		for _, i := range n.Interfaces {
			used[strings.Split(pve.IfaceAddress(i), "/")[0]] = true
		}
	}
	for _, n := range nodes {
		if slices.ContainsFunc(have, func(w pve.WireGuardNode) bool { return w.NodeID == n.Name }) {
			continue
		}
		if n.IP == "" {
			return nil, false, fmt.Errorf("node %s has no address in the cluster status", n.Name)
		}
		fabric := a.infra.Net.Fabric
		addr := ""
		for i := 1; i < 250 && addr == ""; i++ {
			if c := host(fabric, i); fabric.Contains(c) && !used[c.String()] {
				addr = c.String()
			}
		}
		if addr == "" {
			return nil, false, fmt.Errorf("no free address in %s", fabric)
		}
		used[addr] = true
		if err := s.api.CreateWireGuardNode(ctx, fabricID, n.Name, n.IP, pve.WireGuardIface{
			Name: fabricIface, ListenPort: fabricPort, Address: fmt.Sprintf("%s/%d", addr, fabric.Bits()), MTU: fabricMTU,
		}); err != nil {
			return nil, false, fmt.Errorf("fabric node %s: %w", n.Name, err)
		}
		a.ok("node %s joined the fabric as %s", n.Name, addr)
		changed = true
	}
	if have, err = s.api.WireGuardNodes(ctx, fabricID); err != nil {
		return nil, false, err
	}
	var addrs []string
	for _, n := range have {
		var peers []string
		for _, o := range have {
			if o.NodeID != n.NodeID {
				peers = append(peers, pve.InternalPeer(o.NodeID, fabricIface))
			}
		}
		sort.Strings(peers)
		cur := slices.Clone(n.Peers)
		sort.Strings(cur)
		if !slices.Equal(cur, peers) {
			if err := s.api.SetWireGuardPeers(ctx, fabricID, n, peers); err != nil {
				return nil, false, fmt.Errorf("peers of %s: %w", n.NodeID, err)
			}
			a.ok("peers of %s updated", n.NodeID)
			changed = true
		}
		for _, i := range n.Interfaces {
			if ip := pve.IfaceAddress(i); ip != "" {
				addrs = append(addrs, strings.Split(ip, "/")[0])
			}
		}
	}
	sort.Strings(addrs)
	return addrs, changed, nil
}

func (a *app) report1(changed bool, format string, args ...any) {
	if changed {
		a.ok(format+" created or updated", args...)
	} else {
		a.info(format+" unchanged", args...)
	}
}

// --- firewall ----------------------------------------------------------------

// Firewall IP sets of the datacenter firewall (rules apply to every node).
const (
	ipsetNodes  = "okd-nodes"  // public addresses of the Proxmox nodes
	ipsetAdmin  = "okd-admin"  // ADMIN_ALLOWED_SOURCES
	ipsetRunner = "okd-runner" // the runner on the uplink network
)

// clusterFirewallRules are the [okd] rules, placed at the top of the
// datacenter firewall: SSH and web UI only from the admin networks, the
// other nodes (cluster operations; the runner reaches them through the
// SNAT of node 1) and the runner; corosync and WireGuard between the
// nodes; VXLAN only inside the fabric. Then an explicit DROP for the
// management ports, so no later ACCEPT rule reopens them; the policy
// drops everything else.
func clusterFirewallRules(fabric string) []pve.FirewallRule {
	in := func(action, source, proto, dport, iface, comment string) pve.FirewallRule {
		return pve.FirewallRule{Type: "in", Action: action, Source: source, Proto: proto, Dport: dport, Iface: iface, Enable: 1, Comment: marker + " " + comment}
	}
	return []pve.FirewallRule{
		in("ACCEPT", "+"+ipsetAdmin, "tcp", "22,8006", "", "admins: SSH and web UI"),
		in("ACCEPT", "+"+ipsetNodes, "tcp", "22,8006", "", "nodes: SSH and API (cluster operations, runner via SNAT)"),
		in("ACCEPT", "+"+ipsetRunner, "tcp", "22,8006", "", "runner: SSH and API"),
		in("ACCEPT", "+"+ipsetNodes, "udp", "5405:5412", "", "nodes: corosync"),
		in("ACCEPT", "+"+ipsetNodes, "udp", itoa(fabricPort), "", "nodes: WireGuard fabric"),
		in("ACCEPT", fabric, "udp", "4789", fabricIface, "VXLAN inside the fabric"),
		in("DROP", "", "tcp", "22,111,3128,8006", "", "management ports from anywhere else"),
		in("DROP", "", "udp", "111", "", "rpcbind from anywhere else"),
	}
}

// ensureFirewall configures the datacenter firewall and enables it with
// policy DROP - only after the admin and runner rules are in place.
func (a *app) ensureFirewall(ctx context.Context, s *session, nodeIPs []string) error {
	if len(a.opts.adminSources) == 0 {
		return errors.New("ADMIN_ALLOWED_SOURCES (--admin-sources) is empty: the firewall would lock out the administrators")
	}
	a.step("Datacenter firewall (policy DROP, %s rules)", marker)
	if _, err := a.checkFabricNetwork(ctx, s); err != nil {
		return err
	}
	nodes := make([]string, 0, len(nodeIPs))
	for _, ip := range nodeIPs {
		nodes = append(nodes, ip+"/32")
	}
	for _, set := range []struct {
		name, comment string
		cidrs         []string
	}{
		{ipsetNodes, "OKD: Proxmox nodes", nodes},
		{ipsetAdmin, "OKD: administrators (ADMIN_ALLOWED_SOURCES)", a.opts.adminSources},
		{ipsetRunner, "OKD: CI runner", []string{a.infra.runnerAddress() + "/32"}},
	} {
		changed, err := s.api.EnsureIPSet(ctx, set.name, set.comment, set.cidrs)
		if err != nil {
			return fmt.Errorf("ipset %s: %w", set.name, err)
		}
		a.report1(changed, "ipset %s", set.name)
	}
	// The implicit management rules of Proxmox allow SSH and the web UI
	// from local_network (by default the node's whole subnet - at a
	// hosting provider, its other customers): point it at the fabric.
	changed, err := s.api.EnsureAlias(ctx, "local_network", a.infra.Net.Fabric.String(), "OKD: only the fabric counts as local")
	if err != nil {
		return err
	}
	a.report1(changed, "alias local_network")
	changed, err = s.api.EnsureFirewallRules(ctx, pve.ClusterFirewall, marker, clusterFirewallRules(a.infra.Net.Fabric.String()))
	if err != nil {
		return err
	}
	a.report1(changed, "rules %s", marker)
	// Host rules come before the datacenter rules in Proxmox: rules of
	// ours left there (older okdctl) would shadow these. Foreign host
	// rules are reported before the firewall is enabled: a DROP there
	// can lock out the runner, an ACCEPT can open SSH or the API to more
	// than ADMIN_ALLOWED_SOURCES.
	pveNodes, err := s.api.Nodes(ctx)
	if err != nil {
		return err
	}
	for _, n := range pveNodes {
		base := "/nodes/" + n + "/firewall"
		if changed, err := s.api.EnsureFirewallRules(ctx, base, marker, nil); err != nil {
			return err
		} else if changed {
			a.ok("old %s host rules removed on %s", marker, n)
		}
		hostRules, err := s.api.FirewallRules(ctx, base)
		if err != nil {
			return err
		}
		for _, r := range hostRules {
			if r.Enable == 1 && r.Type == "in" {
				a.warn("%s: host rule %d (%s %q) is evaluated before the datacenter rules - it must neither block the runner, nodes or admins nor open SSH or the API", n, r.Pos, r.Action, r.Comment)
			}
		}
	}
	changed, err = s.api.EnsureFirewallOptions(ctx, pve.ClusterFirewall, map[string]string{
		"enable": "1", "policy_in": "DROP", "policy_out": "ACCEPT",
	})
	if err != nil {
		return err
	}
	a.report1(changed, "firewall enabled, policy_in DROP")
	return nil
}

// --- lxc-template ------------------------------------------------------------

// ensureLXCTemplate downloads the newest Debian 13 template on node 1
// and returns its volume ID.
func (a *app) ensureLXCTemplate(ctx context.Context, s *session) (string, error) {
	infra := a.infra
	if want := os.Getenv("LXC_TEMPLATE"); want != "" {
		return a.ensureGivenTemplate(ctx, s, want)
	}
	a.step("Providing the latest %s LXC template", infra.Templates.LXCPrefix)
	// The appliance index is a cached file; refreshing it has no API.
	if err := s.onHost().quiet(ctx, "pveam", "update"); err != nil {
		a.warn("could not refresh the appliance index (%v) - using the cached one", err)
	}
	apps, err := s.api.Appliances(ctx, s.node)
	if err != nil {
		return "", err
	}
	tmpl := latestAppliance(apps, infra.Templates.LXCPrefix)
	if tmpl == "" {
		return "", fmt.Errorf("no %s amd64 template in the appliance index", infra.Templates.LXCPrefix)
	}
	volid := infra.Proxmox.FileStorage + ":vztmpl/" + tmpl
	present, err := s.volumeExists(ctx, infra.Proxmox.FileStorage, "vztmpl", volid)
	if err != nil {
		return "", err
	}
	if present {
		a.info("%s already downloaded", tmpl)
	} else {
		if err := s.api.DownloadAppliance(ctx, s.node, infra.Proxmox.FileStorage, tmpl); err != nil {
			return "", err
		}
		a.ok("downloaded %s", tmpl)
	}
	return volid, nil
}

// ensureGivenTemplate makes sure of the template LXC_TEMPLATE names
// (storage:vztmpl/file): present, or downloaded from the appliance index.
func (a *app) ensureGivenTemplate(ctx context.Context, s *session, volid string) (string, error) {
	storage, file, ok := strings.Cut(volid, ":vztmpl/")
	if !ok || storage == "" || file == "" {
		return "", fmt.Errorf("LXC_TEMPLATE %q: expected <storage>:vztmpl/<file>", volid)
	}
	a.step("Providing the LXC template %s", volid)
	if present, err := s.volumeExists(ctx, storage, "vztmpl", volid); err != nil {
		return "", err
	} else if present {
		a.info("already present")
		return volid, nil
	}
	if err := s.onHost().quiet(ctx, "pveam", "update"); err != nil {
		a.warn("could not refresh the appliance index (%v) - using the cached one", err)
	}
	apps, err := s.api.Appliances(ctx, s.node)
	if err != nil {
		return "", err
	}
	if !slices.ContainsFunc(apps, func(ap pve.Appliance) bool { return ap.Template == file }) {
		return "", fmt.Errorf("%s is neither on %s nor in the appliance index", file, storage)
	}
	if err := s.api.DownloadAppliance(ctx, s.node, storage, file); err != nil {
		return "", err
	}
	a.ok("downloaded %s", file)
	return volid, nil
}

// latestAppliance picks the newest amd64 system template with the prefix.
func latestAppliance(apps []pve.Appliance, prefix string) string {
	var names []string
	for _, ap := range apps {
		if ap.Section == "system" && strings.HasPrefix(ap.Template, prefix+"_") &&
			strings.Contains(ap.Template, "_amd64.") {
			names = append(names, ap.Template)
		}
	}
	if len(names) == 0 {
		return ""
	}
	sort.Slice(names, func(i, j int) bool { return versionLess(names[i], names[j]) })
	return names[len(names)-1]
}

func (s *session) volumeExists(ctx context.Context, storage, content, volid string) (bool, error) {
	items, err := s.api.ListContent(ctx, s.node, storage, content)
	if err != nil {
		return false, err
	}
	for _, it := range items {
		if it.VolID == volid {
			return true, nil
		}
	}
	return false, nil
}

func itoa(i int) string { return fmt.Sprint(i) }
