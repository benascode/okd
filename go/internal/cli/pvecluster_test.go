package cli

import (
	"strings"
	"testing"
)

func TestCheckNodeSet(t *testing.T) {
	ok := []*pveHost{{name: "a", ip: "192.0.2.1", version: "9.3.1"}, {name: "b", ip: "192.0.2.2", version: "9.1"}}
	if err := checkNodeSet(ok); err != nil {
		t.Fatal(err)
	}
	for name, hosts := range map[string][]*pveHost{
		"duplicate":   {{name: "a", ip: "192.0.2.1", version: "9.3"}, {name: "a", ip: "192.0.2.2", version: "9.3"}},
		"same ip":     {{name: "a", ip: "192.0.2.1", version: "9.3"}, {name: "b", ip: "192.0.2.1", version: "9.3"}},
		"mixed major": {{name: "a", ip: "192.0.2.1", version: "9.3"}, {name: "b", ip: "192.0.2.2", version: "8.4"}},
	} {
		if err := checkNodeSet(hosts); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestKeyLines(t *testing.T) {
	lines := []string{
		"ssh-ed25519 AAAA admin",
		`from="192.0.2.9" ssh-ed25519 BBBB pipeline`,
		"ssh-rsa CCCC root@other",
	}
	got := setKeyLine(lines, `from="10.10.20.11,192.0.2.1" ssh-ed25519 BBBB pipeline`)
	if len(got) != 3 || got[2] != `from="10.10.20.11,192.0.2.1" ssh-ed25519 BBBB pipeline` {
		t.Fatalf("setKeyLine: %q", got)
	}
	if len(lines) != 3 || !strings.HasPrefix(lines[1], `from="192.0.2.9"`) {
		t.Fatal("setKeyLine changed its input")
	}
	cur := []string{"ssh-rsa NODE root@pve1", "ssh-ed25519 OLD okd-admin", "ssh-ed25519 KEEP okd-admin"}
	got = reconcileAdminKeys(cur, []string{"ssh-ed25519 KEEP alice", "ssh-ed25519 NEW bob"})
	if strings.Join(got, "|") != "ssh-rsa NODE root@pve1|ssh-ed25519 KEEP okd-admin|ssh-ed25519 NEW okd-admin" {
		t.Fatalf("reconcileAdminKeys: %q", got)
	}
	if keyBlob(`from="x",no-pty ssh-ed25519 AAAA c`) != "ssh-ed25519 AAAA" {
		t.Fatal("keyBlob with options")
	}
}

func TestSetHostLine(t *testing.T) {
	got := setHostLine([]string{"pve1,192.0.2.1 ssh-ed25519 OLD", "other ssh-ed25519 X", ""}, "pve1,192.0.2.1 ssh-ed25519 NEW")
	if strings.Join(got, "|") != "other ssh-ed25519 X|pve1,192.0.2.1 ssh-ed25519 NEW" {
		t.Fatalf("%q", got)
	}
}

func TestClusterFirewallRules(t *testing.T) {
	rules := clusterFirewallRules("10.255.0.0/24")
	last := -1
	for i, r := range rules {
		if !strings.HasPrefix(r.Comment, marker+" ") {
			t.Fatalf("rule %d without marker: %+v", i, r)
		}
		if r.Action == "DROP" && last < 0 {
			last = i
		}
		if r.Action == "ACCEPT" && last >= 0 {
			t.Fatalf("ACCEPT after the DROP rules: %+v", r)
		}
	}
	if last < 0 || rules[0].Source != "+"+ipsetAdmin {
		t.Fatalf("admin rule first, management DROP last expected: %+v", rules)
	}
}

func TestIACGrants(t *testing.T) {
	g := iacGrants("local-lvm")
	paths := map[string]string{}
	for _, x := range g {
		paths[x.Path] = x.Role
	}
	if paths["/"] != auditRole || paths["/vms/10010"] != iacRole || paths["/storage/local-lvm"] != iacRole {
		t.Fatalf("%v", paths)
	}
	if _, ok := paths["/vms/10011"]; ok {
		t.Fatal("the run token must not manage the runner")
	}
}
