package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/benascode/okd/go/internal/sshx"
)

// pveHost is one Proxmox node of PVE_NODES, reached as root over SSH.
type pveHost struct {
	addr    string // as given in PVE_NODES (name or address)
	ip      string // its IPv4 address
	name    string // node name (short host name)
	version string // pve-manager version, e.g. 9.3.1
	c       *sshx.Client
}

// run executes argv on the node and returns its trimmed output.
func (h *pveHost) run(ctx context.Context, argv ...string) (string, error) {
	out, err := h.c.Run(ctx, sshx.QuoteAll(argv...), nil, nil)
	if err != nil {
		return strings.TrimSpace(string(out)), fmt.Errorf("%s: %s: %w", h.name, argv[0], err)
	}
	return strings.TrimSpace(string(out)), nil
}

// resolveIPv4 returns the IPv4 address of a node name or address.
func resolveIPv4(ctx context.Context, addr string) (string, error) {
	if ip := net.ParseIP(addr); ip != nil {
		if ip.To4() == nil {
			return "", fmt.Errorf("%s: an IPv4 address is required", addr)
		}
		return ip.String(), nil
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", addr)
	if err != nil || len(ips) == 0 {
		return "", fmt.Errorf("%s does not resolve to an IPv4 address: %w", addr, err)
	}
	return ips[0].String(), nil
}

var pveVersionRE = regexp.MustCompile(`pve-manager/(\d+\.\d+(?:\.\d+)?)`)

// dialNodes connects to every node of --nodes as root (key auth, known
// hosts) and reads its name and version.
func (a *app) dialNodes(ctx context.Context) ([]*pveHost, error) {
	if len(a.opts.nodes) == 0 {
		return nil, fmt.Errorf("no Proxmox nodes: set PVE_NODES or pass --nodes")
	}
	var hosts []*pveHost
	closeAll := func() {
		for _, h := range hosts {
			_ = h.c.Close()
		}
	}
	for _, addr := range a.opts.nodes {
		ip, err := resolveIPv4(ctx, addr)
		if err != nil {
			closeAll()
			return nil, err
		}
		// Public CI logs: derived identifiers are masked before anything
		// (an error included) can print them.
		a.mask(ip)
		c, err := a.dialSSH(ctx, addr, false)
		if err != nil {
			closeAll()
			return nil, err
		}
		h := &pveHost{addr: addr, ip: ip, c: c, name: addr}
		hosts = append(hosts, h)
		if h.name, err = h.run(ctx, "hostname", "-s"); err != nil {
			closeAll()
			return nil, err
		}
		a.mask(h.name)
		v, err := h.run(ctx, "pveversion")
		if err != nil {
			closeAll()
			return nil, err
		}
		m := pveVersionRE.FindStringSubmatch(v)
		if m == nil {
			closeAll()
			return nil, fmt.Errorf("%s: not a Proxmox VE node (pveversion: %q)", addr, v)
		}
		h.version = m[1]
	}
	if err := checkNodeSet(hosts); err != nil {
		closeAll()
		return nil, err
	}
	return hosts, nil
}

// checkNodeSet rejects duplicate nodes and mixed major versions.
func checkNodeSet(hosts []*pveHost) error {
	names, ips := map[string]bool{}, map[string]bool{}
	for _, h := range hosts {
		if names[h.name] || ips[h.ip] {
			return fmt.Errorf("node %s (%s) is listed twice in PVE_NODES", h.name, h.ip)
		}
		names[h.name], ips[h.ip] = true, true
		if major(h.version) != major(hosts[0].version) {
			return fmt.Errorf("node %s runs Proxmox VE %s, %s runs %s: one major version is required", h.name, h.version, hosts[0].name, hosts[0].version)
		}
	}
	return nil
}

func major(v string) string { return strings.SplitN(v, ".", 2)[0] }

// members is the content of /etc/pve/.members.
type members struct {
	Cluster struct {
		Name    string `json:"name"`
		Quorate int    `json:"quorate"`
	} `json:"cluster"`
	NodeList map[string]struct {
		Online int    `json:"online"`
		IP     string `json:"ip"`
	} `json:"nodelist"`
}

func (h *pveHost) members(ctx context.Context) (members, error) {
	var m members
	out, err := h.run(ctx, "cat", "/etc/pve/.members")
	if err != nil {
		return m, err
	}
	if err := json.Unmarshal([]byte(out), &m); err != nil {
		return m, fmt.Errorf("%s: /etc/pve/.members: %w", h.name, err)
	}
	return m, nil
}

func (h *pveHost) inCluster(ctx context.Context) (bool, error) {
	_, err := h.run(ctx, "test", "-f", "/etc/pve/corosync.conf")
	if err == nil {
		return true, nil
	}
	var exit *ssh.ExitError
	if errors.As(err, &exit) && exit.ExitStatus() == 1 {
		return false, nil
	}
	return false, err
}

// ensurePVECluster creates the cluster on node 1 unless it is in one and
// returns its membership.
func (a *app) ensurePVECluster(ctx context.Context, hosts []*pveHost) (members, error) {
	h1 := hosts[0]
	a.step("Proxmox cluster %s on %s (%d node(s))", a.opts.pveCluster, h1.name, len(hosts))
	in, err := h1.inCluster(ctx)
	if err != nil {
		return members{}, err
	}
	if !in {
		if out, err := h1.run(ctx, "pvecm", "create", a.opts.pveCluster, "--link0", h1.ip); err != nil {
			return members{}, fmt.Errorf("pvecm create: %w: %s", err, out)
		}
		a.ok("cluster %s created on %s", a.opts.pveCluster, h1.name)
		if err := a.waitQuorate(ctx, h1, h1.name); err != nil {
			return members{}, err
		}
	}
	m, err := h1.members(ctx)
	if err != nil {
		return members{}, err
	}
	if m.Cluster.Name != a.opts.pveCluster {
		return members{}, fmt.Errorf("%s is in cluster %q, PVE_CLUSTER_NAME is %q", h1.name, m.Cluster.Name, a.opts.pveCluster)
	}
	return m, nil
}

// memberIPs are the addresses of the current members and of hosts: the
// firewall admits both (a live member is never dropped by omission).
func memberIPs(m members, hosts []*pveHost) []string {
	var ips []string
	for _, n := range m.NodeList {
		if n.IP != "" {
			ips = append(ips, n.IP)
		}
	}
	for _, h := range hosts {
		ips = append(ips, h.ip)
	}
	slices.Sort(ips)
	return slices.Compact(ips)
}

// joinNodes joins every node of hosts that is not a member over SSH
// ("pvecm add --use_ssh"); a node in another cluster or with guests stops
// the run. The firewall must admit the joining nodes already.
func (a *app) joinNodes(ctx context.Context, m members, hosts []*pveHost) error {
	h1 := hosts[0]
	for _, h := range hosts[1:] {
		if n, ok := m.NodeList[h.name]; ok {
			// The member of that name is this host (not a reinstalled
			// one reusing it).
			if n.IP != h.ip {
				return fmt.Errorf("cluster member %s has address %s, PVE_NODES resolves it to %s - remove the stale member first", h.name, n.IP, h.ip)
			}
			// A member keeps its root key in the shared authorized_keys
			// (an earlier interrupted join may have lost it, or left only
			// the restricted join entry).
			pub, err := h.run(ctx, "cat", "/root/.ssh/id_rsa.pub")
			if err != nil {
				return fmt.Errorf("%s: root key: %w", h.name, err)
			}
			blob := keyBlob(pub)
			if err := editAuthorizedKeys(ctx, h1, func(lines []string) []string {
				lines = slices.DeleteFunc(lines, func(l string) bool {
					return keyBlob(l) == blob && strings.HasSuffix(l, " okd-join")
				})
				if slices.ContainsFunc(lines, func(l string) bool { return keyBlob(l) == blob }) {
					return lines
				}
				return append(lines, blob+" root@"+h.name)
			}); err != nil {
				return err
			}
			a.info("%s is a member", h.name)
			continue
		}
		if err := a.joinNode(ctx, h1, h); err != nil {
			return err
		}
	}
	return nil
}

// joinNode adds h to the cluster of h1.
func (a *app) joinNode(ctx context.Context, h1, h *pveHost) (retErr error) {
	a.step("Joining %s (%s)", h.name, h.ip)
	if in, err := h.inCluster(ctx); err != nil {
		return err
	} else if in {
		return fmt.Errorf("%s is in another cluster - remove it there first", h.name)
	}
	guests, err := h.run(ctx, "find", "/etc/pve/qemu-server/", "/etc/pve/lxc/", "-name", "*.conf")
	if err != nil {
		return err
	}
	if guests != "" {
		return fmt.Errorf("%s has guests (%s): Proxmox joins only empty nodes", h.name, strings.ReplaceAll(guests, "\n", ", "))
	}
	// pvecm add --use_ssh connects from h to h1 as root: authorize h's key
	// on h1 (only from h) and give h the verified host key of h1.
	pub, err := h.run(ctx, "cat", "/root/.ssh/id_rsa.pub")
	if err != nil {
		return fmt.Errorf("%s has no root key /root/.ssh/id_rsa.pub: %w", h.name, err)
	}
	joinLine := fmt.Sprintf(`from="%s" %s`, h.ip, keyBlob(pub)+" okd-join")
	if err := editAuthorizedKeys(ctx, h1, func(lines []string) []string { return setKeyLine(lines, joinLine) }); err != nil {
		return err
	}
	joined := false
	defer func() {
		// Success: the node's key as Proxmox itself keeps it (the cluster
		// merges keys and keeps the first copy - the restricted one);
		// failure: the temporary line goes.
		final := func(lines []string) []string {
			return slices.DeleteFunc(lines, func(l string) bool { return strings.HasSuffix(l, " okd-join") })
		}
		// Interrupted after pvecm committed the membership: the node is a
		// member and needs its permanent key all the same.
		if !joined {
			if m, err := h1.members(context.WithoutCancel(ctx)); err == nil {
				_, joined = m.NodeList[h.name]
			}
		}
		if joined {
			final = func(lines []string) []string { return setKeyLine(lines, keyBlob(pub)+" root@"+h.name) }
		}
		if err := editAuthorizedKeys(context.WithoutCancel(ctx), h1, final); err != nil && retErr == nil {
			retErr = fmt.Errorf("authorized_keys after joining %s: %w", h.name, err)
		}
	}()
	known := knownhosts.Line([]string{h1.ip}, h1.c.HostKey())
	if _, err := h.c.Run(ctx, `umask 077; mkdir -p /root/.ssh; line="$(cat)"; grep -qxF "$line" /root/.ssh/known_hosts 2>/dev/null || printf '%s\n' "$line" >> /root/.ssh/known_hosts`, strings.NewReader(known), nil); err != nil {
		return fmt.Errorf("%s: known_hosts: %w", h.name, err)
	}
	out, err := h.c.Run(ctx, sshx.QuoteAll("pvecm", "add", h1.ip, "--use_ssh", "1", "--link0", h.ip), nil, &prefixWriter{w: a.out})
	if err != nil {
		return fmt.Errorf("pvecm add on %s: %w: %s", h.name, err, strings.TrimSpace(string(out)))
	}
	if err := a.waitQuorate(ctx, h1, h.name); err != nil {
		return err
	}
	joined = true
	a.ok("%s joined", h.name)
	return nil
}

// waitQuorate waits until node is online in a quorate cluster.
func (a *app) waitQuorate(ctx context.Context, h1 *pveHost, node string) error {
	deadline := time.Now().Add(5 * time.Minute)
	for {
		m, err := h1.members(ctx)
		if err == nil && m.Cluster.Quorate == 1 && m.NodeList[node].Online == 1 {
			return nil
		}
		if time.Now().After(deadline) {
			if err != nil {
				return fmt.Errorf("%s is not online in a quorate cluster after 5 minutes: %w", node, err)
			}
			return fmt.Errorf("%s is not online in a quorate cluster after 5 minutes", node)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Second):
		}
	}
}

// keyBlob returns "type base64" of a public key line (no options, no
// comment).
func keyBlob(line string) string {
	f := strings.Fields(line)
	for i := 0; i+1 < len(f); i++ {
		if strings.HasPrefix(f[i], "ssh-") || strings.HasPrefix(f[i], "ecdsa-") {
			return f[i] + " " + f[i+1]
		}
	}
	return strings.TrimSpace(line)
}

// setKeyLine replaces every line with the same key as line by line (or
// appends it).
func setKeyLine(lines []string, line string) []string {
	blob := keyBlob(line)
	out := slices.DeleteFunc(slices.Clone(lines), func(l string) bool { return keyBlob(l) == blob })
	return append(out, line)
}

// adminKeyComment marks the lines of ADMIN_SSH_KEYS in authorized_keys:
// only these are reconciled (a key removed from the variable goes);
// Proxmox's own lines and other keys stay.
const adminKeyComment = "okd-admin"

// reconcileAdminKeys makes the marked lines exactly keys.
func reconcileAdminKeys(lines, keys []string) []string {
	want := make([]string, 0, len(keys))
	for _, k := range keys {
		want = append(want, keyBlob(k)+" "+adminKeyComment)
	}
	out := slices.DeleteFunc(slices.Clone(lines), func(l string) bool {
		return strings.HasSuffix(l, " "+adminKeyComment) && !slices.Contains(want, l)
	})
	for _, w := range want {
		if !slices.Contains(out, w) {
			out = append(out, w)
		}
	}
	return out
}

// editAuthorizedKeys rewrites root's authorized_keys on h through edit.
// On Proxmox VE the file is a link into /etc/pve/priv (shared by the
// cluster): it is written through the link, never replaced.
func editAuthorizedKeys(ctx context.Context, h *pveHost, edit func([]string) []string) error {
	const file = "/root/.ssh/authorized_keys"
	// A missing file is empty; any other read error stops (an empty list
	// written back would lock everybody out).
	out, err := h.c.Run(ctx, `if [ -e `+file+` ]; then cat `+file+`; fi`, nil, nil)
	if err != nil {
		return fmt.Errorf("%s: read %s: %w", h.name, file, err)
	}
	var lines []string
	for _, l := range strings.Split(string(out), "\n") {
		if l = strings.TrimRight(l, "\r"); strings.TrimSpace(l) != "" {
			lines = append(lines, l)
		}
	}
	next := edit(lines)
	if slices.Equal(next, lines) {
		return nil
	}
	content := strings.Join(next, "\n") + "\n"
	// Written completely next to the link target (in /etc/pve/priv on a
	// cluster node), then renamed over it: the link stays, and an
	// interrupted transfer never leaves a truncated file.
	// mktemp: a unique file per writer; the size check catches a cut
	// transfer. (Deploys run one at a time - concurrency group.)
	write := `set -e; umask 077; mkdir -p /root/.ssh; t="$(readlink -f ` + file + `)"; ` +
		`n="$(mktemp "$t.okdctl.XXXXXX")"; cat > "$n"; ` +
		`if [ "$(wc -c < "$n")" -ne ` + strconv.Itoa(len(content)) + ` ]; then rm -f "$n"; exit 1; fi; mv -f "$n" "$t"`
	if _, err := h.c.Run(ctx, write, strings.NewReader(content), nil); err != nil {
		return fmt.Errorf("%s: %s: %w", h.name, file, err)
	}
	return nil
}
