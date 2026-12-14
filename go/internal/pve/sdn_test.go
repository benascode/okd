package pve

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"
)

// fakeAPI answers GETs from a map and records every other call.
type fakeAPI struct {
	get   map[string]string // path -> JSON of "data"
	calls []string
}

func (f *fakeAPI) Name() string { return "fake" }

func (f *fakeAPI) Do(_ context.Context, method, path string, params url.Values, out any) error {
	if method == "GET" {
		data, ok := f.get[path]
		if !ok {
			return &APIError{Status: 404, Message: "not found"}
		}
		if out == nil {
			return nil
		}
		return json.Unmarshal([]byte(data), out)
	}
	f.calls = append(f.calls, fmt.Sprintf("%s %s %s", method, path, params.Encode()))
	return nil
}

func TestSDNEnsure(t *testing.T) {
	f := &fakeAPI{get: map[string]string{
		"/cluster/sdn/zones/okd": `{"zone":"okd","type":"vxlan","peers":"10.255.0.1,10.255.0.2","mtu":1370}`,
	}}
	c := NewClient(f, nil, nil)
	ctx := context.Background()
	changed, err := c.SDNEnsure(ctx, "/cluster/sdn/zones", "zone", "okd", url.Values{
		"type": {"vxlan"}, "peers": {"10.255.0.1,10.255.0.2"}, "mtu": {"1370"},
	})
	if err != nil || changed || len(f.calls) != 0 {
		t.Fatalf("unchanged zone: changed=%v err=%v calls=%v", changed, err, f.calls)
	}
	if _, err := c.SDNEnsure(ctx, "/cluster/sdn/zones", "zone", "okd", url.Values{"mtu": {"1400"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SDNEnsure(ctx, "/cluster/sdn/vnets", "vnet", "okdnet", url.Values{"zone": {"okd"}}); err != nil {
		t.Fatal(err)
	}
	want := []string{"PUT /cluster/sdn/zones/okd mtu=1400", "POST /cluster/sdn/vnets vnet=okdnet&zone=okd"}
	if strings.Join(f.calls, "|") != strings.Join(want, "|") {
		t.Fatalf("calls %v, want %v", f.calls, want)
	}
}

func TestEnsureSubnetCreates(t *testing.T) {
	f := &fakeAPI{get: map[string]string{}}
	c := NewClient(f, nil, nil)
	if _, err := c.EnsureSubnet(context.Background(), "okdup", "okdup", "10.10.20.0/24", url.Values{"snat": {"1"}}); err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 1 || f.calls[0] != "POST /cluster/sdn/vnets/okdup/subnets snat=1&subnet=10.10.20.0%2F24&type=subnet" {
		t.Fatalf("calls %v", f.calls)
	}
}

func TestEnsureFirewallRules(t *testing.T) {
	want := []FirewallRule{
		{Type: "in", Action: "ACCEPT", Source: "192.0.2.1", Proto: "tcp", Dport: "22", Enable: 1, Comment: "[okd] a"},
		{Type: "in", Action: "ACCEPT", Source: "192.0.2.1", Proto: "udp", Dport: "51820", Enable: 1, Comment: "[okd] b"},
	}
	f := &fakeAPI{get: map[string]string{
		"/nodes/n1/firewall/rules": `[
		 {"pos":0,"type":"in","action":"ACCEPT","source":"192.0.2.1","proto":"tcp","dport":"22","enable":1,"comment":"[okd] a"},
		 {"pos":1,"type":"in","action":"ACCEPT","source":"192.0.2.1","proto":"udp","dport":"51820","enable":1,"comment":"[okd] b"},
		 {"pos":2,"type":"in","action":"DROP","proto":"tcp","dport":"22","enable":1,"comment":"other"}]`,
	}}
	c := NewClient(f, nil, nil)
	ctx := context.Background()
	if changed, err := c.EnsureFirewallRules(ctx, "/nodes/n1/firewall", "[okd]", want); err != nil || changed {
		t.Fatalf("in place: changed=%v err=%v", changed, err)
	}
	// One rule differs: own rules are replaced, the foreign one stays.
	want[1].Dport = "51821"
	if changed, err := c.EnsureFirewallRules(ctx, "/nodes/n1/firewall", "[okd]", want); err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	got := strings.Join(f.calls, "\n")
	for _, w := range []string{
		// The old rules moved down by the two inserted ones.
		"DELETE /nodes/n1/firewall/rules/3 ", "DELETE /nodes/n1/firewall/rules/2 ",
		"dport=51821", "dport=22",
	} {
		if !strings.Contains(got, w) {
			t.Fatalf("missing %q in\n%s", w, got)
		}
	}
	if strings.Contains(got, "rules/4") {
		t.Fatalf("foreign rule touched:\n%s", got)
	}
	if strings.Index(got, "DELETE") < strings.LastIndex(got, "POST") {
		t.Fatalf("old rules deleted before the new ones are in:\n%s", got)
	}
	// Created disabled, enabled top-down (rules/0, rules/1) before the
	// old ones go.
	if !strings.Contains(got, "PUT /nodes/n1/firewall/rules/0 enable=1") || strings.Contains(got, "POST /nodes/n1/firewall/rules action=ACCEPT&comment=%5Bokd%5D+a&dport=22&enable=1") {
		t.Fatalf("rules not created disabled and enabled afterwards:\n%s", got)
	}
	if strings.Index(got, "PUT /nodes/n1/firewall/rules/1") > strings.Index(got, "DELETE") {
		t.Fatalf("old rules deleted before the new ones are enabled:\n%s", got)
	}
	// Order: Proxmox prepends, so the first wanted rule is posted last.
	if i, j := strings.Index(got, "dport=51821"), strings.Index(got, "dport=22&"); i > j {
		t.Fatalf("insert order wrong:\n%s", got)
	}
}

func TestIfaceAddress(t *testing.T) {
	if got := IfaceAddress("name=wg0,listen_port=51820,public_key=x=,ip=10.255.0.1/30,mtu=1420"); got != "10.255.0.1/30" {
		t.Fatal(got)
	}
}

func TestGuestHasTag(t *testing.T) {
	g := Guest{Tags: "okd;test"}
	if !g.HasTag("okd") || g.HasTag("ok") {
		t.Fatal("HasTag")
	}
}

func TestEnsureIPSet(t *testing.T) {
	f := &fakeAPI{get: map[string]string{
		"/cluster/firewall/ipset/okd-nodes": `[{"cidr":"192.0.2.1"},{"cidr":"192.0.2.9"}]`,
	}}
	c := NewClient(f, nil, nil)
	changed, err := c.EnsureIPSet(context.Background(), "okd-nodes", "x", []string{"192.0.2.1", "192.0.2.2"})
	if err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	got := strings.Join(f.calls, "\n")
	if !strings.Contains(got, "DELETE /cluster/firewall/ipset/okd-nodes/192.0.2.9") || !strings.Contains(got, "cidr=192.0.2.2") || strings.Contains(got, "cidr=192.0.2.1") {
		t.Fatalf("calls\n%s", got)
	}
}
