package pve

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// Nodes returns the node names of the cluster.
func (c *Client) Nodes(ctx context.Context) ([]string, error) {
	var nodes []struct {
		Node string `json:"node"`
	}
	if err := c.Get(ctx, "/nodes", nil, &nodes); err != nil {
		return nil, err
	}
	names := make([]string, 0, len(nodes))
	for _, n := range nodes {
		names = append(names, n.Node)
	}
	return names, nil
}

// Task runs an asynchronous call (POST/PUT/DELETE) and waits for its
// worker task. Over pvesh the task already finished when the call returns.
func (c *Client) Task(ctx context.Context, method, node, path string, params url.Values) error {
	var upid string
	if err := c.Do(ctx, method, path, params, &upid); err != nil {
		return err
	}
	return c.WaitTask(ctx, node, upid)
}

// WaitTask polls a worker task until it stops; an empty UPID is a no-op.
func (c *Client) WaitTask(ctx context.Context, node, upid string) error {
	if !strings.HasPrefix(upid, "UPID:") {
		return nil
	}
	path := "/nodes/" + node + "/tasks/" + url.PathEscape(upid) + "/status"
	for {
		var st struct {
			Status     string `json:"status"`
			ExitStatus string `json:"exitstatus"`
		}
		if err := c.Get(ctx, path, nil, &st); err != nil {
			return err
		}
		if st.Status == "stopped" {
			if st.ExitStatus != "OK" && !strings.HasPrefix(st.ExitStatus, "WARNINGS") {
				return fmt.Errorf("task %s failed: %s", upid, st.ExitStatus)
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}

// NextID returns a free VMID.
func (c *Client) NextID(ctx context.Context) (int, error) {
	var id any
	if err := c.Get(ctx, "/cluster/nextid", nil, &id); err != nil {
		return 0, err
	}
	var n int
	_, err := fmt.Sscan(fmt.Sprint(id), &n)
	return n, err
}

// Guest is a VM or container from /cluster/resources.
type Guest struct {
	VMID     int    `json:"vmid"`
	Name     string `json:"name"`
	Node     string `json:"node"`
	Type     string `json:"type"` // qemu | lxc
	Status   string `json:"status"`
	Template int    `json:"template"`
	Tags     string `json:"tags"` // separated by ";"
}

// HasTag reports whether the guest carries the tag.
func (g Guest) HasTag(tag string) bool {
	for _, t := range strings.FieldsFunc(g.Tags, func(r rune) bool { return r == ';' || r == ',' || r == ' ' }) {
		if t == tag {
			return true
		}
	}
	return false
}

// Guests lists all VMs and containers.
func (c *Client) Guests(ctx context.Context) ([]Guest, error) {
	var g []Guest
	err := c.Get(ctx, "/cluster/resources", url.Values{"type": {"vm"}}, &g)
	return g, err
}

// FindGuest returns the guest with the VMID or nil.
func (c *Client) FindGuest(ctx context.Context, vmid int) (*Guest, error) {
	guests, err := c.Guests(ctx)
	if err != nil {
		return nil, err
	}
	for i := range guests {
		if guests[i].VMID == vmid {
			return &guests[i], nil
		}
	}
	return nil, nil
}

// DestroyGuest stops and purges a VM or container (callers confirm
// first); a protection flag is removed before.
func (c *Client) DestroyGuest(ctx context.Context, g Guest) error {
	base := fmt.Sprintf("/nodes/%s/%s/%d", g.Node, g.Type, g.VMID)
	if err := c.Put(ctx, base+"/config", url.Values{"protection": {"0"}}); err != nil {
		return fmt.Errorf("unprotect %s %d: %w", g.Type, g.VMID, err)
	}
	if g.Status == "running" {
		if err := c.Task(ctx, "POST", g.Node, base+"/status/stop", nil); err != nil {
			return fmt.Errorf("stop %s %d: %w", g.Type, g.VMID, err)
		}
	}
	params := url.Values{"purge": {"1"}, "destroy-unreferenced-disks": {"1"}}
	return c.Task(ctx, "DELETE", g.Node, base, params)
}

// StorageContent is one volume on a storage.
type StorageContent struct {
	VolID   string `json:"volid"`
	Content string `json:"content"`
}

// ListContent lists volumes of a storage, optionally filtered by content.
func (c *Client) ListContent(ctx context.Context, node, storage, content string) ([]StorageContent, error) {
	params := url.Values{}
	if content != "" {
		params.Set("content", content)
	}
	var items []StorageContent
	err := c.Get(ctx, "/nodes/"+node+"/storage/"+storage+"/content", params, &items)
	return items, err
}

// DeleteVolume removes a volume (storage:path).
func (c *Client) DeleteVolume(ctx context.Context, node, volid string) error {
	storage, _, ok := strings.Cut(volid, ":")
	if !ok {
		return errors.New("invalid volume ID " + volid)
	}
	return c.Task(ctx, "DELETE", node, "/nodes/"+node+"/storage/"+storage+"/content/"+url.PathEscape(volid), nil)
}

// Appliance is one entry of the appliance index (pveam available).
type Appliance struct {
	Template string `json:"template"`
	Section  string `json:"section"`
	Version  string `json:"version"`
}

// Appliances returns the appliance index after refreshing it.
func (c *Client) Appliances(ctx context.Context, node string) ([]Appliance, error) {
	var list []Appliance
	err := c.Get(ctx, "/nodes/"+node+"/aplinfo", nil, &list)
	return list, err
}

// DownloadAppliance downloads an LXC template to storage.
func (c *Client) DownloadAppliance(ctx context.Context, node, storage, template string) error {
	return c.Task(ctx, "POST", node, "/nodes/"+node+"/aplinfo",
		url.Values{"storage": {storage}, "template": {template}})
}

// NetworkIface is one entry of /nodes/{node}/network.
type NetworkIface struct {
	Iface    string `json:"iface"`
	Type     string `json:"type"`
	CIDR     string `json:"cidr"`
	Comments string `json:"comments"`
	Active   int    `json:"active"`
}

// Networks lists the node's network configuration (including pending).
func (c *Client) Networks(ctx context.Context, node string) ([]NetworkIface, error) {
	var n []NetworkIface
	err := c.Get(ctx, "/nodes/"+node+"/network", nil, &n)
	return n, err
}

// StorageHasContent reports whether a storage is configured for a content
// type (e.g. "import").
func (c *Client) StorageHasContent(ctx context.Context, storage, content string) (bool, error) {
	var st struct {
		Content string `json:"content"`
	}
	if err := c.Get(ctx, "/storage/"+storage, nil, &st); err != nil {
		return false, err
	}
	for _, ct := range strings.Split(st.Content, ",") {
		if strings.TrimSpace(ct) == content {
			return true, nil
		}
	}
	return false, nil
}
