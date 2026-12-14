package cli

import (
	"encoding/binary"
	"fmt"
	"net/netip"
)

// The layout of the lab on the Proxmox side. Networks are configurable
// (--network/OKD_NETWORK, --uplink-network/OKD_UPLINK_NETWORK); guests get
// fixed offsets in them, the same as in OpenTofu (tofu/locals.tf). Host
// names, node names and the domain are never part of the repository.

// Networking (Proxmox SDN).
const (
	// fabricID is the WireGuard fabric between the nodes: the VXLAN of the
	// cluster network runs inside it, so no cluster traffic crosses the
	// provider network in the clear.
	fabricID    = "okdwg"
	fabricIface = "wg0"
	fabricPort  = 51820
	fabricMTU   = 1420
	// clusterZone/clusterVNet: the OKD node network on every node (VXLAN
	// inside the fabric: 1420 - 50 bytes).
	clusterZone = "okd"
	clusterVNet = "okdnet"
	clusterTag  = 1010
	clusterMTU  = 1370
	// uplinkZone/uplinkVNet: the uplink network on the uplink node only,
	// with SNAT to the host's public address. The helper routes the
	// cluster network through it.
	uplinkZone = "okdup"
	uplinkVNet = "okdup"
	// marker tags the firewall rules okdctl manages.
	marker = "[okd]"

	// Host offsets (cidrhost in OpenTofu).
	offsetGateway = 1  // uplink: the Proxmox node (SNAT)
	offsetHelper  = 10 // helper container
	offsetRunner  = 11 // runner container

	// authentikVMID is the Authentik container (tofu/authentik.tf).
	authentikVMID = 10012
)

// networks are the address ranges of the lab.
type networks struct {
	Cluster netip.Prefix // OKD nodes, helper, runner
	Uplink  netip.Prefix // helper and runner towards the Proxmox node
	Fabric  netip.Prefix // WireGuard addresses of the Proxmox nodes
}

func parseNetworks(cluster, uplink, fabric string) (networks, error) {
	var n networks
	for _, p := range []struct {
		name, value string
		dst         *netip.Prefix
	}{
		{"cluster network", cluster, &n.Cluster},
		{"uplink network", uplink, &n.Uplink},
		{"fabric network", fabric, &n.Fabric},
	} {
		pfx, err := netip.ParsePrefix(p.value)
		if err != nil || !pfx.Addr().Is4() || pfx.Bits() > 24 || pfx.Bits() < 8 {
			return n, fmt.Errorf("%s %q: an IPv4 network between /8 and /24 is required", p.name, p.value)
		}
		*p.dst = pfx.Masked()
	}
	if n.Cluster.Overlaps(n.Uplink) || n.Cluster.Overlaps(n.Fabric) || n.Uplink.Overlaps(n.Fabric) {
		return n, fmt.Errorf("cluster %s, uplink %s and fabric %s must not overlap", n.Cluster, n.Uplink, n.Fabric)
	}
	return n, nil
}

// host returns the address at offset in p (like cidrhost).
func host(p netip.Prefix, offset int) netip.Addr {
	b := p.Addr().As4()
	v := binary.BigEndian.Uint32(b[:]) + uint32(offset) //nolint:gosec // small positive offsets
	binary.BigEndian.PutUint32(b[:], v)
	return netip.AddrFrom4(b)
}

// cidr returns the address at offset with the prefix length of p.
func cidr(p netip.Prefix, offset int) string {
	return netip.PrefixFrom(host(p, offset), p.Bits()).String()
}

// nic is a container interface.
type nic struct {
	Bridge    string
	IPAddress string // CIDR
	Gateway   string
	MTU       int
}

// runnerSpec is the CI runner container.
type runnerSpec struct {
	VMID       int
	Hostname   string
	Memory     int // MiB
	Cores      int
	DiskSize   int // GB
	Interfaces []nic
}

// layout holds what the host helpers need.
type layout struct {
	Proxmox struct {
		Host        string
		FileStorage string // templates
		LXCStorage  string
	}
	Templates struct{ LXCPrefix string }
	Net       networks
	Runner    runnerSpec
}

func newLayout(pveHost string, n networks) *layout {
	l := &layout{Net: n}
	l.Proxmox.Host = pveHost
	l.Proxmox.FileStorage = "local"
	l.Proxmox.LXCStorage = "local-lvm"
	l.Templates.LXCPrefix = "debian-13-standard"
	l.Runner = runnerSpec{
		VMID: 10011, Hostname: "okd-runner", Memory: 4096, Cores: 4, DiskSize: 40,
		Interfaces: []nic{
			{Bridge: uplinkVNet, IPAddress: cidr(n.Uplink, offsetRunner), Gateway: host(n.Uplink, offsetGateway).String()},
			{Bridge: clusterVNet, IPAddress: cidr(n.Cluster, offsetRunner), MTU: clusterMTU},
		},
	}
	return l
}

// helperAddress is the helper's address on the uplink (public access).
func (l *layout) helperAddress() string { return host(l.Net.Uplink, offsetHelper).String() }

// runnerAddress is the runner's address on the uplink (host firewall).
func (l *layout) runnerAddress() string { return host(l.Net.Uplink, offsetRunner).String() }
