package pve

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"strings"
)

// ClusterNode is a node of the cluster with its address (corosync link).
type ClusterNode struct {
	Name   string `json:"name"`
	IP     string `json:"ip"`
	Online int    `json:"online"`
	Type   string `json:"type"`
}

// ClusterNodes returns the nodes of the cluster (a standalone host: one).
func (c *Client) ClusterNodes(ctx context.Context) ([]ClusterNode, error) {
	var all []ClusterNode
	if err := c.Get(ctx, "/cluster/status", nil, &all); err != nil {
		return nil, err
	}
	var nodes []ClusterNode
	for _, n := range all {
		if n.Type == "node" {
			nodes = append(nodes, n)
		}
	}
	slices.SortFunc(nodes, func(a, b ClusterNode) int { return strings.Compare(a.Name, b.Name) })
	return nodes, nil
}

// WireGuardNode is a node of a WireGuard fabric as the API returns it.
type WireGuardNode struct {
	NodeID     string   `json:"node_id"`
	Endpoint   string   `json:"endpoint"`
	Interfaces []string `json:"interfaces"`
	Peers      []string `json:"peers"`
	Role       string   `json:"role"`
}

// FabricExists reports whether the SDN fabric id exists.
func (c *Client) FabricExists(ctx context.Context, id string) (bool, error) {
	var list []struct {
		ID string `json:"id"`
	}
	if err := c.Get(ctx, "/cluster/sdn/fabrics/fabric", nil, &list); err != nil {
		return false, err
	}
	return slices.ContainsFunc(list, func(f struct {
		ID string `json:"id"`
	}) bool {
		return f.ID == id
	}), nil
}

// CreateWireGuardFabric creates a WireGuard fabric (keepalive in seconds).
func (c *Client) CreateWireGuardFabric(ctx context.Context, id string, keepalive int) error {
	return c.Post(ctx, "/cluster/sdn/fabrics/fabric", url.Values{
		"id": {id}, "protocol": {"wireguard"}, "persistent_keepalive": {itoa(keepalive)},
	}, nil)
}

// DeleteFabric removes a fabric with all its nodes; missing is ignored.
func (c *Client) DeleteFabric(ctx context.Context, id string) (bool, error) {
	nodes, err := c.WireGuardNodes(ctx, id)
	if NotFound(err) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	// Peers first: a node referenced by another one cannot be removed.
	for _, n := range nodes {
		if len(n.Peers) == 0 {
			continue
		}
		if err := c.Put(ctx, "/cluster/sdn/fabrics/node/"+id+"/"+n.NodeID, url.Values{
			"protocol": {"wireguard"}, "interfaces": n.Interfaces, "delete": {"peers"},
		}); err != nil {
			return false, err
		}
	}
	for _, n := range nodes {
		if err := c.Delete(ctx, "/cluster/sdn/fabrics/node/"+id+"/"+n.NodeID, nil); err != nil && !NotFound(err) {
			return false, err
		}
	}
	err = c.Delete(ctx, "/cluster/sdn/fabrics/fabric/"+id, nil)
	if NotFound(err) {
		return false, nil
	}
	return err == nil, err
}

// WireGuardNodes lists the nodes of a fabric.
func (c *Client) WireGuardNodes(ctx context.Context, fabric string) ([]WireGuardNode, error) {
	var nodes []WireGuardNode
	err := c.Get(ctx, "/cluster/sdn/fabrics/node/"+fabric, nil, &nodes)
	return nodes, err
}

// WireGuardIface is the interface of a node in a WireGuard fabric.
type WireGuardIface struct {
	Name       string
	ListenPort int
	Address    string // CIDR
	MTU        int
}

func (w WireGuardIface) String() string {
	return fmt.Sprintf("name=%s,listen_port=%d,ip=%s,mtu=%d", w.Name, w.ListenPort, w.Address, w.MTU)
}

// CreateWireGuardNode adds a node (internal role) to the fabric; Proxmox
// generates its key pair. Peers are set afterwards (SetWireGuardPeers),
// once every node exists.
func (c *Client) CreateWireGuardNode(ctx context.Context, fabric, node, endpoint string, iface WireGuardIface) error {
	return c.Post(ctx, "/cluster/sdn/fabrics/node/"+fabric, url.Values{
		"node_id": {node}, "protocol": {"wireguard"}, "role": {"internal"},
		"endpoint": {endpoint}, "interfaces": {iface.String()},
	}, nil)
}

// SetWireGuardPeers replaces the peers of a node. The API needs the
// interfaces (with the generated public key) in the same call.
func (c *Client) SetWireGuardPeers(ctx context.Context, fabric string, n WireGuardNode, peers []string) error {
	return c.Put(ctx, "/cluster/sdn/fabrics/node/"+fabric+"/"+n.NodeID, url.Values{
		"protocol": {"wireguard"}, "interfaces": n.Interfaces, "peers": peers,
	})
}

// InternalPeer is the peer entry for another node of the same fabric.
func InternalPeer(node, iface string) string {
	return "type=internal,node=" + node + ",node_iface=" + iface + ",iface=" + iface
}

// IfaceAddress returns the ip= value of a fabric interface string.
func IfaceAddress(iface string) string {
	for _, kv := range strings.Split(iface, ",") {
		if v, ok := strings.CutPrefix(kv, "ip="); ok {
			return v
		}
	}
	return ""
}

// SDNObject is a zone, VNet or subnet with its settings.
type SDNObject map[string]any

// SDNGet returns the object at path (e.g. /cluster/sdn/zones/okd) or nil.
func (c *Client) SDNGet(ctx context.Context, path string) (SDNObject, error) {
	var o SDNObject
	err := c.Get(ctx, path, nil, &o)
	if NotFound(err) {
		return nil, nil
	}
	return o, err
}

// SDNEnsure creates the object (POST to parent with idKey=id) or updates
// the given settings when it exists. It reports whether it changed
// anything; settings already equal are not written again.
func (c *Client) SDNEnsure(ctx context.Context, parent, idKey, id string, settings url.Values) (bool, error) {
	path := parent + "/" + url.PathEscape(id)
	cur, err := c.SDNGet(ctx, path)
	if err != nil {
		return false, err
	}
	if cur == nil {
		p := url.Values{idKey: {id}}
		for k, v := range settings {
			p[k] = v
		}
		return true, c.Post(ctx, parent, p, nil)
	}
	diff := url.Values{}
	for k, v := range settings {
		if k == "type" { // fixed after creation
			continue
		}
		if fmt.Sprint(cur[k]) != strings.Join(v, ",") {
			diff[k] = v
		}
	}
	if len(diff) == 0 {
		return false, nil
	}
	return true, c.Put(ctx, path, diff)
}

// SDNDelete removes an SDN object; missing is ignored.
func (c *Client) SDNDelete(ctx context.Context, path string) (bool, error) {
	err := c.Delete(ctx, path, nil)
	if NotFound(err) {
		return false, nil
	}
	return err == nil, err
}

// SDNPending reports whether the SDN configuration has changes that are
// not applied yet.
func (c *Client) SDNPending(ctx context.Context) (bool, error) {
	for _, p := range []string{"/cluster/sdn/zones", "/cluster/sdn/vnets"} {
		var list []struct {
			State string `json:"state"`
		}
		if err := c.Get(ctx, p, url.Values{"pending": {"1"}}, &list); err != nil {
			return false, err
		}
		for _, o := range list {
			if o.State != "" {
				return true, nil
			}
		}
	}
	type pending struct {
		State string `json:"state"`
	}
	var fabrics struct {
		Fabrics []pending `json:"fabrics"`
		Nodes   []pending `json:"nodes"`
	}
	if err := c.Get(ctx, "/cluster/sdn/fabrics/all", url.Values{"pending": {"1"}}, &fabrics); err != nil {
		return false, err
	}
	for _, o := range append(fabrics.Fabrics, fabrics.Nodes...) {
		if o.State != "" {
			return true, nil
		}
	}
	return false, nil
}

// ApplySDN applies the SDN configuration on all nodes and waits.
func (c *Client) ApplySDN(ctx context.Context) error {
	var upid string
	if err := c.Do(ctx, "PUT", "/cluster/sdn", nil, &upid); err != nil {
		return err
	}
	// UPID:<node>:...: the task runs on the node that took the call.
	parts := strings.Split(upid, ":")
	if len(parts) < 2 {
		return nil
	}
	return c.WaitTask(ctx, parts[1], upid)
}

// SubnetID is the id Proxmox gives a subnet ("<zone>-10.10.20.0-24").
func SubnetID(zone, cidr string) string {
	return zone + "-" + strings.ReplaceAll(cidr, "/", "-")
}

// EnsureSubnet creates or updates a subnet of a VNet in zone.
func (c *Client) EnsureSubnet(ctx context.Context, vnet, zone, cidr string, settings url.Values) (bool, error) {
	parent := "/cluster/sdn/vnets/" + vnet + "/subnets"
	id := SubnetID(zone, cidr)
	cur, err := c.SDNGet(ctx, parent+"/"+id)
	if err != nil {
		return false, err
	}
	if cur == nil {
		p := url.Values{"subnet": {cidr}, "type": {"subnet"}}
		for k, v := range settings {
			p[k] = v
		}
		return true, c.Post(ctx, parent, p, nil)
	}
	return c.SDNEnsure(ctx, parent, "subnet", id, settings)
}
