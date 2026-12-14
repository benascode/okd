package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/benascode/okd/go/internal/csr"
	"github.com/benascode/okd/go/internal/pve"
)

func (a *app) clusterCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "cluster",
		Short: "Operate the OKD installation (deploy jobs and helper node)",
	}
	cmd.AddCommand(a.startCommand(), a.approveCommand())
	return cmd
}

// clusterVM is one entry of the OpenTofu output "cluster_vms".
type clusterVM struct {
	Name string `json:"name"`
	VMID int    `json:"vmid"`
	Node string `json:"node"`
	Role string `json:"role"`
}

func (a *app) startCommand() *cobra.Command {
	var roles []string
	var vmsFile string
	cmd := &cobra.Command{
		Use:   "start",
		Short: "Power on the cluster VMs listed by OpenTofu",
		Long: `Reads the OpenTofu output "cluster_vms" (JSON, from --vms or stdin) and
starts the VMs that are not running, through the API token in PM_API_URL,
PM_API_TOKEN_ID and PM_API_TOKEN_SECRET:

  tofu -chdir=tofu output -json cluster_vms | okdctl cluster start`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			in := a.in
			if vmsFile != "" {
				f, err := os.Open(vmsFile)
				if err != nil {
					return err
				}
				defer f.Close()
				in = f
			}
			return a.runStart(cmd.Context(), in, roles)
		},
	}
	cmd.Flags().StringSliceVar(&roles, "role", nil, "only these roles (bootstrap, control-plane, worker; default: all)")
	cmd.Flags().StringVar(&vmsFile, "vms", "", "file with the output cluster_vms (default: stdin)")
	return cmd
}

func (a *app) runStart(ctx context.Context, in io.Reader, roles []string) error {
	data, err := io.ReadAll(io.LimitReader(in, 1<<20))
	if err != nil {
		return err
	}
	var vms []clusterVM
	if err := json.Unmarshal(data, &vms); err != nil {
		return fmt.Errorf("stdin is not the JSON of the output cluster_vms: %w", err)
	}
	api, err := a.tokenClient()
	if err != nil {
		return err
	}
	guests, err := api.Guests(ctx)
	if err != nil {
		return err
	}
	for _, vm := range vms {
		if len(roles) > 0 && !slices.Contains(roles, vm.Role) {
			continue
		}
		i := slices.IndexFunc(guests, func(g pve.Guest) bool { return g.VMID == vm.VMID })
		if i < 0 {
			return fmt.Errorf("VM %d (%s) does not exist - run the OpenTofu apply first", vm.VMID, vm.Name)
		}
		if g := guests[i]; g.Name != vm.Name || g.Node != vm.Node {
			return fmt.Errorf("VMID %d is %s on %s, expected %s on %s", vm.VMID, g.Name, g.Node, vm.Name, vm.Node)
		} else if g.Status == "running" {
			a.info("%s (%d) already running", vm.Name, vm.VMID)
			continue
		}
		path := fmt.Sprintf("/nodes/%s/qemu/%d/status/start", vm.Node, vm.VMID)
		if err := api.Task(ctx, "POST", vm.Node, path, nil); err != nil {
			return fmt.Errorf("start %s: %w", vm.Name, err)
		}
		a.ok("%s (%d) started on %s", vm.Name, vm.VMID, vm.Node)
	}
	return nil
}

// tokenClient returns an API client authenticated with the CI token from
// PM_API_URL, PM_API_TOKEN_ID and PM_API_TOKEN_SECRET; the certificate is
// checked against the system trust store (the runner trusts the Proxmox
// root CA) or the pinned fingerprint.
func (a *app) tokenClient() (*pve.Client, error) {
	apiURL, id, secret := os.Getenv("PM_API_URL"), os.Getenv("PM_API_TOKEN_ID"), os.Getenv("PM_API_TOKEN_SECRET")
	if apiURL == "" || id == "" || secret == "" {
		return nil, errors.New("PM_API_URL, PM_API_TOKEN_ID and PM_API_TOKEN_SECRET must be set")
	}
	https, err := pve.NewHTTPS(apiURL, pve.HTTPSOptions{Fingerprint: a.opts.fingerprint, VerifyChain: true})
	if err != nil {
		return nil, err
	}
	https.UseToken(id, secret)
	return pve.NewClient(https, nil, a.errOut), nil
}

// --- approve-csrs (runs on the helper node) ----------------------------------

type approveOptions struct {
	nodes    []string // name=address
	state    string   // file of the enrollments in progress
	domain   string
	oc       string
	timeout  time.Duration
	interval time.Duration
}

func (a *app) approveCommand() *cobra.Command {
	o := approveOptions{}
	cmd := &cobra.Command{
		Use:   "approve-csrs",
		Short: "Approve the kubelet certificates of the expected nodes until all are Ready",
		Long: `Runs on the helper node next to the installer (oc and KUBECONFIG). On
platform "none" nobody approves the certificates of new nodes; this command
approves only kubelet requests of the nodes given with --nodes: the first
client certificate of a node that is not registered yet, client renewals
by the node itself and serving certificates with exactly the node's name
and address. Every other request stays pending. It returns when all nodes
are Ready and no request was approved for three rounds (the serving
certificates follow the Ready state), or fails after --timeout.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.runApprove(cmd.Context(), o)
		},
	}
	f := cmd.Flags()
	f.StringSliceVar(&o.nodes, "nodes", nil, "expected nodes as name=address (required)")
	f.StringVar(&o.domain, "domain", "", "cluster domain (<name>.<base domain>): allowed DNS names <node>.<domain>")
	f.StringVar(&o.oc, "oc", "oc", "oc binary")
	f.StringVar(&o.state, "state", "", "keep the enrollments in progress in this file (one key per node across runs)")
	f.DurationVar(&o.timeout, "timeout", 60*time.Minute, "give up after")
	f.DurationVar(&o.interval, "interval", 20*time.Second, "pause between rounds")
	_ = cmd.MarkFlagRequired("nodes")
	return cmd
}

func (a *app) runApprove(ctx context.Context, o approveOptions) error {
	nodes := map[string]netip.Addr{}
	for _, n := range o.nodes {
		name, addr, ok := strings.Cut(n, "=")
		ip, err := netip.ParseAddr(addr)
		if !ok || name == "" || err != nil {
			return fmt.Errorf("--nodes: %q is not name=address", n)
		}
		nodes[name] = ip
	}
	policy := csr.Policy{Nodes: nodes, Domain: o.domain}
	ctx, cancel := context.WithTimeout(ctx, o.timeout)
	defer cancel()
	skipped := map[string]bool{}
	enrolling, err := loadEnrolling(o.state) // node -> approved bootstrap CSR
	if err != nil {
		return err
	}
	quiet := 0
	for {
		ready, approved, err := a.approveRound(ctx, o.oc, &policy, skipped, enrolling, func() error { return saveEnrolling(o.state, enrolling) })
		if err != nil {
			return err
		}
		if approved > 0 || !ready {
			quiet = 0
		} else if quiet++; quiet >= 3 {
			a.ok("all %d nodes are Ready", len(nodes))
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("nodes not Ready after %s", o.timeout)
		case <-time.After(o.interval):
		}
	}
}

// approveRound approves what the policy allows and reports whether every
// expected node is Ready and how many requests it approved or failed to
// approve (both keep the loop going). Failing oc calls (API not up yet)
// are retried.
func (a *app) approveRound(ctx context.Context, oc string, p *csr.Policy, skipped map[string]bool, enrolling map[string]string, persist func() error) (bool, int, error) {
	out, err := exec.CommandContext(ctx, oc, "get", "nodes", "-o", "json").Output()
	if err != nil {
		a.info("oc get nodes: %v (retrying)", err)
		return false, 0, nil
	}
	registered, ready, err := csr.Nodes(out)
	if err != nil {
		return false, 0, err
	}
	p.Registered = registered
	for _, n := range registered {
		delete(enrolling, n)
	}
	if err := persist(); err != nil {
		return false, 0, err
	}
	out, err = exec.CommandContext(ctx, oc, "get", "csr", "-o", "json").Output()
	if err != nil {
		a.info("oc get csr: %v (retrying)", err)
		return false, 0, nil
	}
	reqs, err := csr.ParseList(out)
	if err != nil {
		return false, 0, err
	}
	approved, failed := 0, 0
	for _, r := range reqs {
		if !r.Pending {
			continue
		}
		ok, why := p.Decide(r)
		// One enrollment per node until it registered: a second key for the
		// same identity waits for a human.
		node := csr.EnrollingNode(r)
		if ok && node != "" && enrolling[node] != "" && enrolling[node] != r.Name {
			ok, why = false, fmt.Sprintf("node %s is already enrolling with %s", node, enrolling[node])
		}
		if !ok {
			if !skipped[r.Name] {
				a.warn("left pending: %s (%s)", r.Name, why)
				skipped[r.Name] = true
			}
			continue
		}
		// Recorded before the approval: a run that stops right after it
		// must not approve another key for the node.
		if node != "" && enrolling[node] == "" {
			enrolling[node] = r.Name
			if err := persist(); err != nil {
				return false, approved + failed, err
			}
		}
		if msg, err := exec.CommandContext(ctx, oc, "adm", "certificate", "approve", r.Name).CombinedOutput(); err != nil {
			// Not a quiet round: retried until approved or timed out.
			a.warn("approve %s: %v: %s", r.Name, err, strings.TrimSpace(string(msg)))
			failed++
			continue
		}
		approved++
		a.ok("approved %s (%s)", r.Name, r.SignerName)
	}
	for n := range p.Nodes {
		if !slices.Contains(ready, n) {
			return false, approved + failed, nil
		}
	}
	return true, approved + failed, nil
}

// loadEnrolling reads the enrollments in progress (missing file: none).
func loadEnrolling(file string) (map[string]string, error) {
	m := map[string]string{}
	if file == "" {
		return m, nil
	}
	data, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return m, nil
	} else if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	return m, nil
}

// saveEnrolling writes them before the next round, so a new run never
// approves a second key for a node whose first one is not registered.
func saveEnrolling(file string, m map[string]string) error {
	if file == "" {
		return nil
	}
	data, err := json.Marshal(m)
	if err != nil {
		return err
	}
	tmp := file + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, file)
}
