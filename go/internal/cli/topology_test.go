package cli

import "testing"

func TestParseNetworks(t *testing.T) {
	n, err := parseNetworks("10.10.10.0/24", "10.10.20.5/24", "10.255.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	if n.Uplink.String() != "10.10.20.0/24" {
		t.Fatalf("uplink not masked: %s", n.Uplink)
	}
	if got := cidr(n.Cluster, offsetRunner); got != "10.10.10.11/24" {
		t.Fatalf("cidr = %s", got)
	}
	l := newLayout("pve.example.com", n)
	if l.runnerAddress() != "10.10.20.11" || l.Runner.Interfaces[0].Gateway != "10.10.20.1" {
		t.Fatalf("runner %+v", l.Runner)
	}
	for _, bad := range [][3]string{
		{"10.10.10.0/24", "10.10.10.0/25", "10.255.0.0/24"},
		{"10.10.10.0/28", "10.10.20.0/24", "10.255.0.0/24"},
		{"fd00::/64", "10.10.20.0/24", "10.255.0.0/24"},
		{"x", "10.10.20.0/24", "10.255.0.0/24"},
	} {
		if _, err := parseNetworks(bad[0], bad[1], bad[2]); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}
