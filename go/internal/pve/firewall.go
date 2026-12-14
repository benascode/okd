package pve

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strings"
)

// FirewallRule is a rule of the cluster (cluster.fw) or a node (host.fw)
// firewall.
type FirewallRule struct {
	Pos     int    `json:"pos"`
	Type    string `json:"type"`
	Action  string `json:"action"`
	Source  string `json:"source"`
	Proto   string `json:"proto"`
	Dport   string `json:"dport"`
	Iface   string `json:"iface"`
	Comment string `json:"comment"`
	Enable  int    `json:"enable"`
}

// Same reports whether r has the same effect as other (position aside).
func (r FirewallRule) Same(other FirewallRule) bool {
	return r.Type == other.Type && r.Action == other.Action && r.Source == other.Source &&
		r.Proto == other.Proto && r.Dport == other.Dport && r.Iface == other.Iface && r.Comment == other.Comment && r.Enable == other.Enable
}

// ClusterFirewall is the base path of the datacenter firewall, whose
// rules apply to every node.
const ClusterFirewall = "/cluster/firewall"

// FirewallRules lists the rules under base (ClusterFirewall or
// /nodes/<node>/firewall) in order.
func (c *Client) FirewallRules(ctx context.Context, base string) ([]FirewallRule, error) {
	var rules []FirewallRule
	err := c.Get(ctx, base+"/rules", nil, &rules)
	return rules, err
}

// EnsureFirewallRules makes the rules under base whose comment contains
// marker exactly want, placed at the top (before rules that drop the same
// ports). Other rules stay untouched. It reports whether it changed rules.
func (c *Client) EnsureFirewallRules(ctx context.Context, base, marker string, want []FirewallRule) (bool, error) {
	rules, err := c.FirewallRules(ctx, base)
	if err != nil {
		return false, err
	}
	var own []FirewallRule
	for _, r := range rules {
		if strings.Contains(r.Comment, marker) {
			own = append(own, r)
		}
	}
	if sameRules(own, want) && (len(own) == 0 || own[len(own)-1].Pos == len(own)-1) {
		return false, nil
	}
	// Proxmox always inserts a new rule on top (pos is ignored on
	// create): the new rules go in disabled and in reverse, which leaves
	// them in order at positions 0..len(want)-1. Then they are enabled
	// top-down - every ACCEPT before the DROP below it - and the old
	// ones go last: access never depends on a gap.
	for i := len(want) - 1; i >= 0; i-- {
		r := want[i]
		p := url.Values{
			"type": {r.Type}, "action": {r.Action},
			"enable": {"0"}, "comment": {r.Comment},
		}
		for k, v := range map[string]string{"source": r.Source, "proto": r.Proto, "dport": r.Dport, "iface": r.Iface} {
			if v != "" {
				p.Set(k, v)
			}
		}
		if err := c.Post(ctx, base+"/rules", p, nil); err != nil {
			return false, err
		}
	}
	for i, r := range want {
		if r.Enable == 0 {
			continue
		}
		if err := c.Put(ctx, base+"/rules/"+itoa(i), url.Values{"enable": {"1"}}); err != nil {
			return false, err
		}
	}
	// Delete the old ones from the bottom (shifted by the inserted rules):
	// positions above stay valid.
	for i := len(own) - 1; i >= 0; i-- {
		if err := c.Delete(ctx, base+"/rules/"+itoa(own[i].Pos+len(want)), nil); err != nil {
			return false, err
		}
	}
	return true, nil
}

func sameRules(have, want []FirewallRule) bool {
	if len(have) != len(want) {
		return false
	}
	for i := range have {
		if !have[i].Same(want[i]) {
			return false
		}
	}
	return true
}

// EnsureIPSet makes the cluster IP set name contain exactly cidrs.
func (c *Client) EnsureIPSet(ctx context.Context, name, comment string, cidrs []string) (bool, error) {
	base := ClusterFirewall + "/ipset"
	var entries []struct {
		CIDR string `json:"cidr"`
	}
	err := c.Get(ctx, base+"/"+name, nil, &entries)
	changed := false
	switch {
	case NotFound(err) || isNoIPSet(err):
		if err := c.Post(ctx, base, url.Values{"name": {name}, "comment": {comment}}, nil); err != nil {
			return false, err
		}
		changed = true
	case err != nil:
		return false, err
	}
	// Proxmox stores a /32 as the bare address: compare normalised.
	want := make([]string, 0, len(cidrs))
	for _, c := range cidrs {
		want = append(want, normCIDR(c))
	}
	want = slices.Compact(slices.Sorted(slices.Values(want)))
	have := map[string]bool{}
	for _, e := range entries {
		have[normCIDR(e.CIDR)] = true
	}
	// Missing entries first, stale ones afterwards: access never depends
	// on a gap.
	for _, cidr := range want {
		if have[cidr] {
			continue
		}
		if err := c.Post(ctx, base+"/"+name, url.Values{"cidr": {cidr}}, nil); err != nil {
			return false, fmt.Errorf("ipset %s: %s: %w", name, cidr, err)
		}
		have[cidr] = true
		changed = true
	}
	for _, e := range entries {
		if slices.Contains(want, normCIDR(e.CIDR)) {
			continue
		}
		if err := c.Delete(ctx, base+"/"+name+"/"+url.PathEscape(e.CIDR), nil); err != nil {
			return false, err
		}
		changed = true
	}
	return changed, nil
}

// normCIDR writes a host prefix (/32, /128) as the bare address, as
// Proxmox keeps it, and a network in its canonical form.
func normCIDR(c string) string {
	if p, err := netip.ParsePrefix(c); err == nil {
		if p.IsSingleIP() {
			return p.Addr().String()
		}
		return p.Masked().String()
	}
	return c
}

func isNoIPSet(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && strings.Contains(apiErr.Message, "no such IPSet")
}

// DeleteIPSet removes a cluster IP set with its entries; missing is fine.
func (c *Client) DeleteIPSet(ctx context.Context, name string) error {
	base := ClusterFirewall + "/ipset/" + name
	var entries []struct {
		CIDR string `json:"cidr"`
	}
	if err := c.Get(ctx, base, nil, &entries); NotFound(err) || isNoIPSet(err) {
		return nil
	} else if err != nil {
		return err
	}
	for _, e := range entries {
		if err := c.Delete(ctx, base+"/"+url.PathEscape(e.CIDR), nil); err != nil {
			return err
		}
	}
	return c.Delete(ctx, base, nil)
}

// EnsureAlias makes the cluster firewall alias name point to cidr.
func (c *Client) EnsureAlias(ctx context.Context, name, cidr, comment string) (bool, error) {
	var a struct {
		CIDR string `json:"cidr"`
	}
	err := c.Get(ctx, ClusterFirewall+"/aliases/"+name, nil, &a)
	switch {
	case err == nil && a.CIDR == cidr:
		return false, nil
	case err == nil:
		return true, c.Put(ctx, ClusterFirewall+"/aliases/"+name, url.Values{"cidr": {cidr}, "comment": {comment}})
	case NotFound(err) || strings.Contains(err.Error(), "no such alias"):
		return true, c.Post(ctx, ClusterFirewall+"/aliases", url.Values{"name": {name}, "cidr": {cidr}, "comment": {comment}}, nil)
	default:
		return false, err
	}
}

// EnsureFirewallOptions sets options of the firewall under base (only the
// given keys) and reports whether one differed.
func (c *Client) EnsureFirewallOptions(ctx context.Context, base string, want map[string]string) (bool, error) {
	var have map[string]any
	if err := c.Get(ctx, base+"/options", nil, &have); err != nil {
		return false, err
	}
	p := url.Values{}
	for k, v := range want {
		if fmt.Sprint(have[k]) != v {
			p.Set(k, v)
		}
	}
	if len(p) == 0 {
		return false, nil
	}
	return true, c.Put(ctx, base+"/options", p)
}
