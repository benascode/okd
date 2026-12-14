package cli

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/benascode/okd/go/internal/pve"
)

// guestTag marks every guest of the cluster (OpenTofu sets it as well).
const guestTag = "okd"

func (a *app) teardownCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "teardown",
		Short: "Remove everything okdctl and OpenTofu created on the Proxmox cluster",
		Long: `Destroys the guests in the pool "okd" (cluster VMs, helper, Authentik) and
the runner container with the OpenTofu state, the SDN networks, the
WireGuard fabric, the pool and the IaC user (with its run tokens) and
roles. Asks before it starts (--yes skips the question).

Stays: the Proxmox cluster itself, the hardening and the datacenter
firewall (its rules keep the nodes reachable for the administrators),
other guests.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			defer a.closeSession()
			return a.runTeardown(cmd.Context())
		},
	}
}

func (a *app) runTeardown(ctx context.Context) error {
	s, err := a.session(ctx)
	if err != nil {
		return err
	}
	all, err := s.api.Guests(ctx)
	if err != nil {
		return err
	}
	// Ours: the guests in the pool (OpenTofu) and the runner container
	// (VMID, type, name, node and tag must all match) - never a guest only
	// because of its tag.
	pooled, err := s.api.PoolGuests(ctx, guestPool)
	if err != nil {
		return err
	}
	// A guest at a reserved VMID that left the pool (a moved helper
	// holds the CA) stops the teardown before anything is destroyed.
	for _, g := range all {
		if slices.Contains(managedVMIDs, g.VMID) && !slices.Contains(pooled, g.VMID) {
			return fmt.Errorf("%s %d (%s) is at a reserved VMID but not in pool %q - put it back or free the VMID first", g.Type, g.VMID, g.Name, guestPool)
		}
	}
	var guests []pve.Guest
	for _, g := range all {
		r := a.infra.Runner
		runner := g.VMID == r.VMID && g.Type == "lxc" && g.Name == r.Hostname && g.Node == s.node && g.HasTag(guestTag)
		if !slices.Contains(pooled, g.VMID) && !runner {
			continue
		}
		// Somebody else's guest in the pool stops the teardown before
		// anything is destroyed.
		if !runner && !isManaged(g) {
			return fmt.Errorf("pool %q holds %s %d (%s) that this deployment does not manage - move it out of the pool first", guestPool, g.Type, g.VMID, g.Name)
		}
		guests = append(guests, g)
	}
	var names []string
	for _, g := range guests {
		names = append(names, fmt.Sprintf("%d %s (%s)", g.VMID, g.Name, g.Node))
	}
	fmt.Fprintf(a.errOut, "This destroys %d guest(s) of pool %q and the runner%s\nand removes the networks %s/%s, the fabric %s and %s.\n",
		len(guests), guestPool, listOrNone(names), clusterVNet, uplinkVNet, fabricID, iacUser)
	if !a.confirm("Continue?") {
		return errAborted
	}
	for _, g := range guests {
		a.step("Destroying %s %d (%s)", g.Type, g.VMID, g.Name)
		if err := s.api.DestroyGuest(ctx, g); err != nil {
			return err
		}
	}

	a.step("Removing the SDN networks")
	for _, p := range []string{
		"/cluster/sdn/vnets/" + uplinkVNet + "/subnets/" + pve.SubnetID(uplinkZone, a.infra.Net.Uplink.String()),
		"/cluster/sdn/vnets/" + uplinkVNet,
		"/cluster/sdn/vnets/" + clusterVNet,
		"/cluster/sdn/zones/" + uplinkZone,
		"/cluster/sdn/zones/" + clusterZone,
	} {
		removed, err := s.api.SDNDelete(ctx, p)
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		if removed {
			a.ok("%s removed", p)
		}
	}
	if removed, err := s.api.DeleteFabric(ctx, fabricID); err != nil {
		return err
	} else if removed {
		a.ok("fabric %s removed", fabricID)
	}
	if err := s.api.ApplySDN(ctx); err != nil {
		return err
	}
	a.ok("SDN configuration applied")

	if ok, err := s.api.DeleteUser(ctx, iacUser); err != nil {
		return err
	} else if ok {
		a.ok("user %s removed (with its tokens)", iacUser)
	}
	for _, r := range []string{iacRole, auditRole} {
		if ok, err := s.api.DeleteRole(ctx, r); err != nil {
			return err
		} else if ok {
			a.ok("role %s removed", r)
		}
	}
	if ok, err := s.api.DeletePool(ctx, guestPool); err != nil {
		return err
	} else if ok {
		a.ok("pool %s removed", guestPool)
	}
	return nil
}

func listOrNone(items []string) string {
	if len(items) == 0 {
		return " (none)"
	}
	return ":\n  " + strings.Join(items, "\n  ")
}
