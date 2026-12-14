package pve

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// IaCPrivileges are what the run token of a deploy may do inside its
// scope (the VMIDs and the pool of the cluster guests, the VM storage, the
// cluster SDN zones): OpenTofu (bpg/proxmox) creates the containers and the
// cluster VMs, and "okdctl cluster start" powers them on. No user, network,
// console, migration or guest-exec rights, nothing outside the scope.
// Pool.Allocate (it only means something on /pool/okd): Proxmox VE 9 needs
// it to put a guest into the pool - together with VM.Allocate on that
// guest, which the token has for the managed VMIDs only.
var IaCPrivileges = []string{
	"Datastore.AllocateSpace",
	"Pool.Allocate",
	"SDN.Use",
	"VM.Allocate", "VM.Audit",
	"VM.Config.CDROM", "VM.Config.CPU", "VM.Config.Cloudinit", "VM.Config.Disk",
	"VM.Config.HWType", "VM.Config.Memory", "VM.Config.Network", "VM.Config.Options",
	"VM.PowerMgmt",
}

// AuditPrivileges let the token read the cluster (nodes, storages,
// templates, guests) without changing anything outside its scope.
var AuditPrivileges = []string{"Datastore.Audit", "Pool.Audit", "SDN.Audit", "Sys.Audit", "VM.Audit"}

// Grant is a role on an ACL path.
type Grant struct {
	Path string
	Role string
}

// Token is a freshly created API token.
type Token struct {
	ID     string `json:"full-tokenid"`
	Secret string `json:"value"`
}

// EnsureRole creates or updates a role with the given privileges.
func (c *Client) EnsureRole(ctx context.Context, role string, privs []string) error {
	p := strings.Join(privs, ",")
	err := c.Put(ctx, "/access/roles/"+role, url.Values{"privs": {p}})
	if err == nil {
		return nil
	}
	if !NotFound(err) {
		return err
	}
	return c.Post(ctx, "/access/roles", url.Values{"roleid": {role}, "privs": {p}}, nil)
}

// EnsureUser creates the user if needed and makes its ACLs exactly the
// grants. A privilege-separated token has at most the intersection of the
// user's and its own ACLs.
func (c *Client) EnsureUser(ctx context.Context, user string, grants []Grant) error {
	var u struct {
		Enable *int  `json:"enable"`
		Expire int64 `json:"expire"`
	}
	err := c.Get(ctx, "/access/users/"+user, nil, &u)
	switch {
	case NotFound(err):
		if err := c.Post(ctx, "/access/users", url.Values{"userid": {user}, "comment": {"OKD deploy (run tokens only)"}}, nil); err != nil {
			return err
		}
	case err != nil:
		return err
	case u.Enable != nil && *u.Enable == 0:
		return fmt.Errorf("user %s is disabled - enable it first", user)
	case expired(u.Expire):
		return fmt.Errorf("user %s has expired - extend it first", user)
	}
	return c.ensureACLs(ctx, "users", user, grants)
}

// CreateRunToken creates a privilege-separated token that expires after
// lifetime, with exactly the grants as its ACLs. Expired tokens of the
// user whose name starts with prefix are removed first.
func (c *Client) CreateRunToken(ctx context.Context, user, prefix string, lifetime time.Duration, grants []Grant) (Token, string, error) {
	var tokens []struct {
		ID     string `json:"tokenid"`
		Expire int64  `json:"expire"`
	}
	if err := c.Get(ctx, "/access/users/"+user+"/token", nil, &tokens); err != nil {
		return Token{}, "", err
	}
	for _, t := range tokens {
		if strings.HasPrefix(t.ID, prefix) && expired(t.Expire) {
			if err := c.DeleteToken(ctx, user, t.ID); err != nil {
				return Token{}, "", err
			}
		}
	}
	name := fmt.Sprintf("%s%d", prefix, time.Now().UnixNano())
	params := url.Values{
		"privsep": {"1"},
		"expire":  {strconv.FormatInt(time.Now().Add(lifetime).Unix(), 10)},
		"comment": {"okdctl ci deploy"},
	}
	var tok Token
	if err := c.Post(ctx, "/access/users/"+user+"/token/"+name, params, &tok); err != nil {
		return Token{}, "", err
	}
	if tok.ID == "" || tok.Secret == "" {
		_ = c.DeleteToken(context.WithoutCancel(ctx), user, name)
		return Token{}, "", errors.New("the API returned no token")
	}
	if err := c.ensureACLs(ctx, "tokens", tok.ID, grants); err != nil {
		_ = c.DeleteToken(context.WithoutCancel(ctx), user, name)
		return Token{}, "", err
	}
	return tok, name, nil
}

// DeleteToken removes a token of the user; a missing token is no error.
func (c *Client) DeleteToken(ctx context.Context, user, name string) error {
	// Its ACLs first: Proxmox keeps them in user.cfg after the token is
	// gone (and warns about them on every call) - and they can only be
	// removed through the API while the token exists. The token goes
	// even if that fails: stale ACLs are harmless, a live token is not.
	aclErr := c.ensureACLs(ctx, "tokens", user+"!"+name, nil)
	err := c.Delete(ctx, "/access/users/"+user+"/token/"+name, nil)
	if NotFound(err) {
		err = nil
	}
	if aclErr != nil {
		aclErr = fmt.Errorf("ACLs of token %s: %w", name, aclErr)
	}
	return errors.Join(err, aclErr)
}

func expired(epoch int64) bool { return epoch > 0 && epoch < time.Now().Unix() }

// DeleteUser removes a user; missing users are ignored (false).
func (c *Client) DeleteUser(ctx context.Context, user string) (bool, error) {
	err := c.Delete(ctx, "/access/users/"+user, nil)
	if NotFound(err) {
		return false, nil
	}
	return err == nil, err
}

// DeleteRole removes a role; missing roles are ignored (false).
func (c *Client) DeleteRole(ctx context.Context, role string) (bool, error) {
	err := c.Delete(ctx, "/access/roles/"+role, nil)
	if NotFound(err) {
		return false, nil
	}
	return err == nil, err
}

// EnsurePool creates the resource pool if it does not exist.
func (c *Client) EnsurePool(ctx context.Context, pool, comment string) (bool, error) {
	err := c.Get(ctx, "/pools/"+pool, nil, nil)
	if err == nil {
		return false, nil
	}
	if !NotFound(err) {
		return false, err
	}
	return true, c.Post(ctx, "/pools", url.Values{"poolid": {pool}, "comment": {comment}}, nil)
}

// PoolGuests returns the VMIDs in a pool (nil if the pool is missing).
func (c *Client) PoolGuests(ctx context.Context, pool string) ([]int, error) {
	var p struct {
		Members []struct {
			VMID int    `json:"vmid"`
			Type string `json:"type"`
		} `json:"members"`
	}
	err := c.Get(ctx, "/pools/"+pool, nil, &p)
	if NotFound(err) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	var ids []int
	for _, m := range p.Members {
		if m.Type == "qemu" || m.Type == "lxc" {
			ids = append(ids, m.VMID)
		}
	}
	return ids, nil
}

// PoolOtherMembers lists the members of pool that are not guests
// (storage, SDN zones): the pool's role grants rights on them too.
func (c *Client) PoolOtherMembers(ctx context.Context, pool string) ([]string, error) {
	var p struct {
		Members []struct {
			ID   string `json:"id"`
			Type string `json:"type"`
		} `json:"members"`
	}
	err := c.Get(ctx, "/pools/"+pool, nil, &p)
	if NotFound(err) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	var other []string
	for _, m := range p.Members {
		if m.Type != "qemu" && m.Type != "lxc" {
			other = append(other, m.ID)
		}
	}
	return other, nil
}

// DeletePool removes an (empty) pool; missing is ignored.
func (c *Client) DeletePool(ctx context.Context, pool string) (bool, error) {
	err := c.Delete(ctx, "/pools/"+pool, nil)
	if NotFound(err) {
		return false, nil
	}
	return err == nil, err
}

// ensureACLs makes the ACL entries of a user ("users") or token
// ("tokens") exactly the grants: missing ones are added, every other entry
// of that principal (e.g. a broader grant of an earlier version) removed.
func (c *Client) ensureACLs(ctx context.Context, kind, id string, grants []Grant) error {
	var acls []struct {
		Path   string `json:"path"`
		Type   string `json:"type"` // user, token, group
		UGID   string `json:"ugid"`
		RoleID string `json:"roleid"`
	}
	if err := c.Get(ctx, "/access/acl", nil, &acls); err != nil {
		return err
	}
	typ := strings.TrimSuffix(kind, "s")
	have := map[Grant]bool{}
	for _, e := range acls {
		if e.Type != typ || e.UGID != id {
			continue
		}
		g := Grant{Path: e.Path, Role: e.RoleID}
		if slices.Contains(grants, g) {
			have[g] = true
			continue
		}
		if err := c.Put(ctx, "/access/acl", url.Values{"path": {e.Path}, kind: {id}, "roles": {e.RoleID}, "delete": {"1"}}); err != nil {
			return fmt.Errorf("remove ACL %s %s: %w", e.Path, e.RoleID, err)
		}
	}
	for _, g := range grants {
		if have[g] {
			continue
		}
		if err := c.Put(ctx, "/access/acl", url.Values{"path": {g.Path}, kind: {id}, "roles": {g.Role}}); err != nil {
			return fmt.Errorf("ACL %s: %w", g.Path, err)
		}
	}
	return nil
}
