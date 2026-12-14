<p align="center">
  <img src=".github/assets/banner.svg" alt="okd - Proxmox VE cluster and OKD as code: the pipeline joins and hardens the Proxmox nodes, installs single-node or highly available OKD over PXE and adds Longhorn, KubeVirt and Authentik" width="100%">
</p>

<p align="center">
  <a href="https://github.com/benascode/okd/actions/workflows/ci.yml"><img src="https://github.com/benascode/okd/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="License: MIT"></a>
  <a href="https://go.dev/"><img src="https://img.shields.io/badge/go-1.27.5-00ADD8?logo=go&logoColor=white" alt="Go 1.27.5"></a>
  <a href="https://opentofu.org/"><img src="https://img.shields.io/badge/opentofu-1.13.11-FFDA18?logo=opentofu&logoColor=black" alt="OpenTofu 1.13.11"></a>
  <a href="https://docs.ansible.com/ansible-core/"><img src="https://img.shields.io/badge/ansible--core-2.22.1-1A1A1A?logo=ansible&logoColor=white" alt="ansible-core 2.22.1"></a>
</p>

<p align="center">
  <a href="https://okd.io/"><img src="https://img.shields.io/badge/OKD-5.0.0--okd--scos.10-EE0000?logo=redhatopenshift&logoColor=white" alt="OKD 5.0.0-okd-scos.10"></a>
  <a href="https://www.proxmox.com/en/products/proxmox-virtual-environment/overview"><img src="https://img.shields.io/badge/proxmox%20VE-9.3%2B-E57000?logo=proxmox&logoColor=white" alt="Proxmox VE 9.3+"></a>
  <a href="https://www.wireguard.com/"><img src="https://img.shields.io/badge/wireguard-SDN%20fabric-88171A?logo=wireguard&logoColor=white" alt="WireGuard SDN fabric"></a>
  <a href="https://www.debian.org/"><img src="https://img.shields.io/badge/debian-13-A81D33?logo=debian&logoColor=white" alt="Debian 13"></a>
  <a href="https://goauthentik.io/"><img src="https://img.shields.io/badge/authentik-2026.11.0-FD4B2D?logo=authentik&logoColor=white" alt="Authentik 2026.11.0"></a>
  <a href="https://longhorn.io/"><img src="https://img.shields.io/badge/longhorn-1.13.0-5F224B?logo=rancher&logoColor=white" alt="Longhorn 1.13.0"></a>
  <a href="https://kubevirt.io/"><img src="https://img.shields.io/badge/kubevirt-HCO%201.18.1-00AAB5?logo=kubernetes&logoColor=white" alt="KubeVirt HCO 1.18.1"></a>
  <a href="https://cert-manager.io/"><img src="https://img.shields.io/badge/cert--manager-v1.21.3-326CE5?logo=kubernetes&logoColor=white" alt="cert-manager v1.21.3"></a>
  <a href="https://letsencrypt.org/"><img src="https://img.shields.io/badge/let%27s%20encrypt-DNS--01-003A70?logo=letsencrypt&logoColor=white" alt="Let's Encrypt DNS-01"></a>
  <a href="https://www.postgresql.org/"><img src="https://img.shields.io/badge/postgresql-19%20%7C%2018.7-4169E1?logo=postgresql&logoColor=white" alt="PostgreSQL 19 (state) and 18.7 (Authentik)"></a>
  <a href="https://github.com/features/actions"><img src="https://img.shields.io/badge/github%20actions-CI%2FCD-2088FF?logo=githubactions&logoColor=white" alt="GitHub Actions"></a>
  <a href="https://docs.gitlab.com/ci/"><img src="https://img.shields.io/badge/gitlab%20ci-fallback-FC6D26?logo=gitlab&logoColor=white" alt="GitLab CI"></a>
</p>

# okd

A Proxmox VE cluster and OKD (the community distribution of OpenShift)
as code. Start with two or more freshly installed Proxmox VE nodes. One
`okdctl pve bootstrap` from the admin workstation prepares node 1 and
the CI runner. From then on a pipeline run does the rest:

1. It joins the nodes into a Proxmox cluster, hardens them and builds
   an encrypted network between them.
2. It installs OKD, either as a single node (`sno`) or highly available
   (`ha`: three control plane nodes and two or three workers).
3. It adds Longhorn, KubeVirt and Authentik as the login provider.

Everything installation-specific (node addresses, domain, admin networks
and keys) comes from environment secrets or variables; the repository
holds only examples (see [Configuration](#configuration)).

## Contents

- [Features](#features)
- [How it works](#how-it-works)
- [Network plan](#network-plan)
- [Requirements](#requirements)
- [Quick start](#quick-start)
- [Configuration](#configuration)
- [Usage](#usage)
- [Operations](#operations)
- [Security](#security)
- [Design notes](#design-notes)
- [Limitations](#limitations)
- [Development](#development)
- [License](#license)

## Features

- **Proxmox cluster from plain nodes**: `PVE_NODES` lists any number of
  nodes (at least two). The pipeline creates the cluster on node 1 and
  joins the others with `pvecm add`. It checks first that each node runs
  the same major release, has no guests and belongs to no other cluster.
  A node added to the list later is joined by the next run.
- **Hardening** of every node:
  - datacenter firewall with policy `DROP`, SSH and web UI only from the
    admin networks, the other nodes and the runner;
  - SSH with keys only;
  - fail2ban for SSH and the web UI;
  - daily Debian security updates;
  - `pve-no-subscription` instead of the enterprise repositories (without
    a subscription);
  - kernel network hardening.
- **Encrypted network between the nodes**: a WireGuard SDN fabric, and
  the cluster network as VXLAN inside it, so no cluster traffic crosses
  the provider network in clear text.
- **Two topologies** (`OKD_TOPOLOGY`):
  - `sno`: a single node with bootstrap in place;
  - `ha`: three control plane nodes and `OKD_WORKERS` (2 or 3) workers,
    placed round-robin over the Proxmox nodes. A temporary bootstrap
    node exists only during the installation.
- **OKD 5.0** (`5.0.0-okd-scos.10`) on platform `none`. Installer and
  client are checked against the release's SHA-256 sums, the SCOS boot
  images against the checksums in the installer's stream metadata.
- **PXE install**: the VMs start with empty disks. The helper answers
  DHCP with an iPXE script per MAC address. No ISO, no snippets, no
  root-only VM arguments.
- **Short-lived API tokens**: every run creates its own Proxmox token
  (expires after six hours, deleted at the end). There is no long-lived
  token secret.
- **Scoped certificate approval**: `okdctl cluster approve-csrs`
  approves only:
  - the first client certificate of an expected node (remembered across
    runs);
  - renewals by the node itself;
  - serving certificates with exactly the node's own name and address.

  Everything else stays pending.
- **Add-ons**:
  - Longhorn on a dedicated data disk per workload node (a
    MachineConfig mounts it; iscsid; default disks only on labelled
    nodes; replicas = number of workload nodes, at most 3);
  - KubeVirt through the HyperConverged operator with a pinned CSV and
    its own storage class `longhorn-vm` (RWX block volumes for live
    migration, CSI clones and snapshots);
  - Authentik in its own container as the OpenID Connect login of OKD,
    with the administrator from the deploy secrets;
  - optional Let's Encrypt certificates for the console, the login, the
    API and Authentik (cert-manager and certbot, DNS-01 at Cloudflare);
  - silences for the alerts that are expected in this setup.
- **mTLS from one internal CA** (`okdctl pki` on the helper):
  - browsers log in at Authentik with client certificates;
  - Authentik reaches its database with a service certificate (a
    person's certificate never fits there, and the reverse);
  - Longhorn's managers talk gRPC over mTLS;
  - the CA key never leaves the helper.
- **Safe re-runs**:
  - a run continues where an earlier one stopped;
  - a node that joined the cluster is never reinstalled over PXE;
  - removed workers are drained and deleted from the cluster before
    their VM goes;
  - a workers' Longhorn replicas move away before the worker goes, and
    the run stops if the remaining workers cannot hold them;
  - a topology, name, domain or network change, the removal of a control
    plane node and the replacement of helper or Authentik are refused.

## How it works

```mermaid
flowchart LR
  subgraph admin[Admin workstation]
    ctl[okdctl pve bootstrap<br/>okdctl auth client-cert]
  end
  subgraph gh[GitHub]
    wf[Deploy workflow]
  end
  subgraph n1[Proxmox node 1]
    runner[runner<br/>OpenTofu, Ansible, PostgreSQL 19]
    helper[helper<br/>NAT, DNS/DHCP, PXE, HAProxy, CA]
    auth[Authentik<br/>nginx mTLS, PostgreSQL 18]
  end
  subgraph n2[Proxmox node 2 ... n]
    vms[OKD nodes]
  end
  ctl -- SSH / API --> n1
  wf -- job --> runner
  runner -- root SSH, run token --> n1
  runner -- root SSH --> n2
  runner -- SSH --> helper
  runner -- SSH --> auth
  helper -- DHCP, PXE, Ignition, LB --> vms
  helper -- VXLAN in WireGuard --> vms
```

**Once, from the admin workstation:** `okdctl pve bootstrap` runs as
root on node 1 (API or SSH). It sets up:

- the pool, the roles `OKDIaC`/`OKDAudit` and the user `okd-iac@pve`
  (no token);
- the uplink network with SNAT;
- the Debian 13 LXC template;
- the runner container (GitHub Actions runner or GitLab Runner,
  PostgreSQL 19 for the OpenTofu state, Proxmox root CA, pipeline SSH
  key);
- the datacenter firewall on node 1 (admins, nodes, runner): the runner
  reaches the nodes over SSH before the first pipeline run;
- `okdctl pve trust`: the pipeline key is authorised for root on every
  node, restricted to the runner's addresses (`from=`), and the node
  host keys go into the runner's `known_hosts`.

**Every run:** the Deploy workflow runs `okdctl ci deploy apply` on the
runner:

0. **Preflight** (read-only, on the helper of the last run): an installed
   cluster keeps its topology, name, domain and networks.
1. **Proxmox** (`okdctl pve apply`):
   - form or extend the cluster;
   - IaC access;
   - admin keys;
   - datacenter firewall;
   - WireGuard fabric, the VXLAN zone `okd` (VNet `okdnet`) and the
     uplink zone `okdup`;
   - the runner gets its second interface in the cluster network.
2. **Hardening**: playbook `pve.yml` on all nodes.
3. **Run token**: `okd-iac@pve!run-<time>`, with the user's grants and
   an expiry; deleted with its ACLs at the end of the run (a run that is
   killed leaves it until the expiry: the next run removes it).
4. **OpenTofu** creates the helper, the Authentik container and the
   cluster VMs (powered off, fixed MAC addresses) and writes the Ansible
   inventory. Before that, workers that are leaving are drained and
   deleted (`decommission.yml`).
5. **`site.yml`**:
   - helper: routing/NAT, CA, dnsmasq, nginx (boot files, Ignition),
     installer and Ignition configs, HAProxy;
   - Authentik: Docker Compose, certificates, blueprint, nginx.
6. **New cluster**:
   - `ha`: OpenTofu adds the bootstrap node; `okdctl cluster start`
     powers the VMs on; the installer waits for the bootstrap; the
     bootstrap node is removed again.
   - `sno`: the single node boots the live system, bootstraps and
     installs itself to its disk.
7. **`install.yml`** approves the node certificates until all nodes are
   Ready, waits for the installation and records the enrolled nodes.
8. **`post-install.yml`**:
   - the etcd hardware speed (`OKD_ETCD_SPEED`);
   - the admin keys of `core` on installed nodes (machine configs);
   - Longhorn;
   - OAuth with Authentik (CA ConfigMap, client secret, `cluster-admin`
     for the group `okd-admins`);
   - KubeVirt after the login (a catalog problem never blocks it), with
     the VM storage class;
   - the Alertmanager configuration and silences for expected alerts;
   - with `CLOUDFLARE_API_TOKEN`: cert-manager, Let's Encrypt
     certificates for `*.apps` (ingress) and `api` (API server).

## Network plan

Defaults; all three networks are variables.

| Network | Default | What |
|---|---|---|
| Cluster (`okdnet`, VXLAN in WireGuard, MTU 1370) | `10.10.10.0/24` | helper `.10`, runner `.11`, Authentik `.12`, `okd-bootstrap` `.20`, `okd-master-01`-`03` `.21`-`.23`, `okd-worker-01`-`03` `.31`-`.33` (`sno`: `okd-master-01` only) |
| Uplink (`okdup`, SNAT on node 1) | `10.10.20.0/24` | gateway `.1` (node 1), helper `.10`, runner `.11` |
| Fabric (WireGuard) | `10.255.0.0/24` | one address per Proxmox node |
| Pods / services (OKD) | `10.128.0.0/14` / `172.30.0.0/16` | inside OKD |

Names in the cluster domain (`<cluster>.<domain>`, served by dnsmasq on
the helper):

- `api`, `api-int` and `*.apps` point to HAProxy on the helper.
- `auth` points to the helper too: HAProxy passes the TLS connection by
  server name to Authentik, with PROXY protocol so that nginx sees the
  real client address.

## Requirements

| What | Version / note |
|---|---|
| Proxmox VE nodes | 9.3 or later, freshly installed, at least two, reachable from each other; root SSH with a key from the admin workstation; no host-level firewall rules that drop SSH or the API (Proxmox evaluates host rules before the datacenter rules - `okdctl` warns about them) |
| Admin workstation | `okdctl` (release archive or `go build`), SSH key for root on the nodes |
| Resources (`ha`, defaults) | 3 × (4 vCPU, 16 GiB, 120 GiB) control plane, 2-3 × (8 vCPU, 16 GiB, 120 + 200 GiB) workers, bootstrap 4 vCPU / 16 GiB during the installation, helper, runner, Authentik |
| Resources (`sno`, defaults) | 8 vCPU, 32 GiB, 120 + 200 GiB |
| Storage | `VM_STORAGE` (default `local-lvm`) on every node; SSDs with power-loss protection recommended for etcd (see [Limitations](#limitations)) |
| DNS | records at your DNS provider for the browser and `oc login`: `api`, `*.apps` and `auth` of the cluster domain as A records to the public address of node 1 (see [Access](#access)) |
| CI | a GitHub repository with an environment `okd` (or GitLab, see below) |

## Quick start

```bash
# On the admin workstation: node 1 first. The nodes are reached as root
# with ~/.ssh/iac (or --ssh-key).
export PVE_NODES=pve1.example.com,pve2.example.com
export RUNNER_TOKEN=...          # GitHub: Settings > Actions > Runners > New self-hosted runner
./okdctl pve bootstrap --ci github --url https://github.com/<owner>/<repo>
```

Then:

1. Set the environment secrets (next section).
2. Run the workflow **Deploy** with `apply`. A new `ha` cluster takes
   about an hour.
3. Issue your client certificate for the login, and import the `.p12`
   into the browser:

   ```bash
   ./okdctl auth client-cert alice      # ~/.config/okdctl/alice.p12 (password asked)
   ```
4. Log in to the console with `authentik` as `OKD_ADMIN_USER`, check
   `oc whoami` and `oc auth can-i '*' '*'`, then set
   `OKD_REMOVE_KUBEADMIN=true` and run Deploy `apply` again: it removes
   the installer's password user `kubeadmin` (and refuses as long as
   `OKD_ADMIN_USER` never logged in to OKD).

Without a CI registration (e.g. a first test), `okdctl pve bootstrap
--register=false` installs the runner only; run `okdctl ci deploy apply`
in the container as its CI user, and register it later with
`okdctl pve runner-register`.

## Configuration

GitHub environment `okd`. Store every value as an **environment
secret**: the runner prints the job environment, and only secrets are
masked there. Values that identify the installation or grant access are
read only from secrets; for the others the workflow also accepts
variables.

**Required**

| Name | What |
|---|---|
| `STATE_PASSPHRASE` | encryption of the OpenTofu state and plans (at least 16 characters) |
| `PVE_NODES` | node addresses or names, comma-separated, node 1 first (it hosts runner, helper, Authentik and the uplink) |
| `ADMIN_ALLOWED_SOURCES` | networks that may reach SSH and the web UI of the nodes, comma-separated (e.g. `198.51.100.0/24`); the run refuses an empty list |
| `BASE_DOMAIN` | e.g. `example.com` (the cluster is `<CLUSTER_NAME>.<BASE_DOMAIN>`) |
| `ADMIN_SSH_KEYS` | OpenSSH public keys, one per line: root on the nodes, helper and Authentik, `core` on the OKD nodes |
| `OKD_ADMIN_USER` | administrator in Authentik: logs in to OKD (`cluster-admin` through `okd-admins`) and administers Authentik (`authentik Admins`); lower-case, not `akadmin`, `kubeadmin` or `system*` |
| `OKD_ADMIN_PASSWORD` | its password (at least 16 characters); every deploy sets it, so change it here, not in Authentik |

**Optional**

| Name | Default | What |
|---|---|---|
| `PVE_CLUSTER_NAME` | `okd` | name of the Proxmox cluster |
| `CLUSTER_NAME` | `okd` | OKD cluster name |
| `OKD_TOPOLOGY` | `ha` | `sno` or `ha` (fixed after the installation) |
| `OKD_WORKERS` | `2` | workers with `ha`: `2` or `3` |
| `OKD_ETCD_SPEED` | `Slower` | etcd timing: `Slower` (longer heartbeat and election timeouts, for consumer SSDs and slower networks) or `Standard` (data-centre hardware); a change rolls etcd out member by member |
| `OKD_PUBLIC_ACCESS` | `false` | `true`: node 1 forwards HTTPS (443) and the API (6443) from `ADMIN_ALLOWED_SOURCES` (IPv4) to the helper (see [Access](#access)) |
| `OKD_ADMIN_EMAIL` | `<OKD_ADMIN_USER>@<cluster domain>` | e-mail of the administrator |
| `OKD_REMOVE_KUBEADMIN` | `false` | `true`: remove the installer's `kubeadmin` user - only after `OKD_ADMIN_USER` logged in to OKD once (the run checks it); break-glass stays: the installer's certificate login on the helper (`/opt/okd-install/auth/kubeconfig-int`) |
| `CLOUDFLARE_API_TOKEN` | - | Let's Encrypt certificates for `*.apps` (console, login, apps), `api` and `auth` through DNS-01 at Cloudflare; a token with "Zone DNS Edit" for the zone of `BASE_DOMAIN`, best restricted to node 1's public address (the cluster's outbound traffic leaves there). Without it OKD's own certificates stay |
| `OKD_NETWORK` | `10.10.10.0/24` | cluster network |
| `OKD_UPLINK_NETWORK` | `10.10.20.0/24` | uplink network |
| `OKD_FABRIC_NETWORK` | `10.255.0.0/24` | WireGuard addresses of the nodes |
| `VM_STORAGE` | `local-lvm` | storage for disks |
| `LXC_TEMPLATE` | latest Debian 13 | template volume for new containers |

Sizes, upstream DNS and versions are OpenTofu variables
(`tofu/variables.tf`) and Ansible group variables
(`ansible/inventory/group_vars/all.yml`).

## Usage

### GitHub Actions

- **CI** (`ci.yml`): lint and tests on every push and pull request
  (GitHub-hosted runners).
- **Deploy** (`deploy.yml`): manual, on the self-hosted runner, `main`
  only.
  - `plan` shows the OpenTofu changes (the Proxmox cluster must exist);
  - `apply` forms/updates the Proxmox cluster and installs or updates
    OKD;
  - `destroy` removes the guests OpenTofu created (the Proxmox cluster
    and its hardening stay).
- **Release** (`release.yml`): `okdctl` archives for Linux, macOS and
  Windows on a `v*.*.*` tag.

### GitLab CI (alternative)

`ci/gitlab-ci.yml` has the same jobs and variable names. Set it as the
CI/CD configuration file.

- GitLab has no `okdctl ci mask`: mark the identifying variables as
  masked and keep the job logs private.
- The runner comes from `okdctl pve bootstrap --ci gitlab` (tag
  `okd-runner`). Validate jobs need a separate runner with tag
  `okd-validate`.
- `deploy:plan` runs on `main`; `deploy:apply` and `deploy:destroy` are
  manual.

## Operations

### Access

The cluster network is reachable only through the helper (HAProxy for
the API, the console, the apps and Authentik).

**DNS.** The cluster names must be resolvable for the browser and
`oc login`. Create these records at the DNS provider of the base
domain (with a proxying provider such as Cloudflare: DNS only - a proxy
ends TLS, so client certificates never reach Authentik, and it does not
forward port 6443):

| Type | Name | Value |
|---|---|---|
| A | `api.<CLUSTER_NAME>.<BASE_DOMAIN>` | public address of node 1 |
| A | `*.apps.<CLUSTER_NAME>.<BASE_DOMAIN>` | public address of node 1 |
| A | `auth.<CLUSTER_NAME>.<BASE_DOMAIN>` | public address of node 1 |

Inside the cluster network the helper answers these names itself.

**Directly from the admin networks** (`OKD_PUBLIC_ACCESS=true`): node 1
forwards 443 and 6443 from `ADMIN_ALLOWED_SOURCES` (IPv4 only) to the
helper; every other source reaches the node itself, where nothing
listens on these ports and the firewall drops them. With the records
above, open `https://console-openshift-console.apps.<CLUSTER_NAME>.<BASE_DOMAIN>`
or run `oc login https://api.<CLUSTER_NAME>.<BASE_DOMAIN>:6443`. With
`CLOUDFLARE_API_TOKEN` the console, the login, the API and Authentik
present Let's Encrypt certificates (cert-manager in the cluster, certbot
on the Authentik container; both renew them); without it OKD's own and
the internal CA's. Client certificates always come from the internal CA
(Let's Encrypt issues none for persons).

**Through SSH** (without public access): the helper's uplink address
(`10.10.20.10` by default) is reachable from node 1:

```bash
ssh -J root@pve1.example.com root@10.10.20.10      # admin key from ADMIN_SSH_KEYS
oc get nodes                                        # break-glass: installer login via api-int
```

For the browser, a SOCKS proxy through the helper is enough (the helper
resolves the cluster names; the browser must send names through the
proxy, e.g. Chrome with `socks5://`, Firefox with "DNS over SOCKS v5"):

```bash
ssh -J root@pve1.example.com -D 1080 -N root@10.10.20.10
# browser proxy socks5://127.0.0.1:1080, then
# https://console-openshift-console.apps.okd.example.com -> log in with "authentik"
```

Without `CLOUDFLARE_API_TOKEN` the browser must trust the internal CA:
the `.p12` from `okdctl auth client-cert` contains it; mark it as
trusted for websites.

### Login and users

- `OKD_ADMIN_USER` is the administrator: member of `okd-admins`
  (`cluster-admin` in OKD) and of `authentik Admins`. Every deploy sets
  its password from `OKD_ADMIN_PASSWORD`.
- Authentik's own first user `akadmin` (also in `okd-admins`) keeps a
  random password: `AUTHENTIK_BOOTSTRAP_PASSWORD` in
  `/opt/authentik/.env` on the Authentik container (break-glass).
- Members of `okd-admins` become `cluster-admin`. Only members of that
  group may use the OKD application.
- Every browser needs a client certificate:
  - `okdctl auth client-cert <name>` creates the key on your machine;
    only the signing request goes to the helper. Valid for 180 days;
    written to `~/.config/okdctl/<name>.p12` (never into a checkout).
  - `okdctl auth revoke <name>` revokes it at once (revocation list on
    nginx).

### Day-to-day

| Task | How |
|---|---|
| Add a Proxmox node | `okdctl pve trust <address>` from the workstation, append it to `PVE_NODES`, Deploy `apply` |
| Third worker / one worker less (`ha`) | set `OKD_WORKERS`, Deploy `apply` (a removed worker is drained and deleted first) |
| Reinstall a node | `oc adm drain`, `oc delete node <name>`, remove its name from `/opt/okd-install/enrolled-nodes` on the helper, wipe the VM disk, Deploy `apply` |
| Change admin keys or admin networks | update `ADMIN_SSH_KEYS` / `ADMIN_ALLOWED_SOURCES`, Deploy `apply` |
| Change the topology | Deploy `destroy`, change `OKD_TOPOLOGY`, Deploy `apply` |
| Remove everything | Deploy `destroy`, then `okdctl pve teardown` (runner, state, networks, fabric, pool, user, roles; the Proxmox cluster, hardening and firewall stay) |
| Re-register the runner | `okdctl pve runner-register --url <repo>` |

Alerts that are expected here are silenced in Alertmanager (the console
hides silenced alerts, nothing is sent): no Insights, no Red Hat pull
secret (the OKD samples come from public registries), no notification
receiver, and Longhorn's disruption budgets that are released only for a
drain. Every deploy recreates missing silences (Alertmanager keeps them
in memory). To get notifications, add a receiver in
`ansible/roles/monitoring/templates/alertmanager.yaml.j2` and remove
`receivers` from `monitoring_expected_alerts`
(`ansible/roles/monitoring/defaults/main.yml`).

The Ignition configs from `openshift-install` contain certificates that
expire after 24 hours. An installation that did not finish within a day
needs Deploy `destroy` and `apply`.

## Security

**Proxmox nodes**

- Datacenter firewall, policy `DROP` in, rules at the top (`[okd]`):
  - SSH and web UI only from `ADMIN_ALLOWED_SOURCES`, the other nodes
    and the runner;
  - corosync and WireGuard only between the nodes;
  - VXLAN only inside the fabric;
  - the implicit management access of the local network is neutralised
    (alias `local_network`).
- SSH with keys only (`prohibit-password`, no keyboard-interactive,
  `MaxAuthTries 3`, no forwarding).
- fail2ban (SSH, web UI; admin networks, nodes and runner are never
  banned), daily security updates, no ICMP redirects or source routing.
- A node joins only if it has no guests and belongs to no other cluster.
  The join key in node 1's `authorized_keys` is restricted to the
  joining node and removed after the join.

**Pipeline access**

- The pipeline key is authorised for root only from the runner's
  addresses.
- Host keys are pinned (`okdctl pve trust`); the pipeline never accepts
  an unknown key.
- API calls use a privilege-separated token per run, expiring after six
  hours:
  - role `OKDAudit` (read) on `/`;
  - role `OKDIaC` only on the pool `okd`, the VMIDs of the managed
    guests, the VM storage and the two SDN zones (`Pool.Allocate`
    puts guests into the pool - only those with a managed VMID);
  - no rights on the runner, other guests, users, the firewall or
    migration.

**OKD**

- The certificate approval is scoped (see [Features](#features)).
- nginx on the helper serves boot files only on the cluster network,
  node configs only to node addresses and the bootstrap config only to
  the bootstrap node; it withdraws them when they are no longer needed.
- DHCP answers only known MAC addresses.
- The machine config server listens only on the cluster network.
- The installer's `kubeadmin` user goes with `OKD_REMOVE_KUBEADMIN=true`,
  and only once `OKD_ADMIN_USER` logged in to OKD (quick start, step 4).
- The automation talks to `api-int` with a copy of the installer
  kubeconfig: that name keeps OKD's own certificate when `api` gets a
  Let's Encrypt one, so the automation never depends on a public CA.

**mTLS and TLS** (internal CA, ECDSA P-384, TLS 1.3)

| Connection | Protection |
|---|---|
| Browser → nginx (Authentik) | mTLS: client certificate of the CA, checked against the revocation list; server certificate of the CA or Let's Encrypt |
| OKD OAuth server → Authentik (back channel) | TLS, server verified with the CA (with Let's Encrypt: the CA and the two Let's Encrypt roots only). Only discovery, keys, token and user info, only from the cluster nodes, client authenticated by its secret |
| nginx → Authentik | TLS, server certificate verified |
| Authentik → PostgreSQL | mTLS: `verify-full`, `pg_hba` `cert` with a service certificate (`OU=okd-service`); isolated Docker network |
| Longhorn manager ↔ instance managers | mTLS (gRPC, `longhorn-grpc-tls` from a separate Longhorn CA: its peers trust only each other) |
| Runner → Proxmox API | TLS, verified against the Proxmox root CA; token |
| Runner → nodes, helper, Authentik | SSH, keys on both sides |
| Proxmox nodes among themselves | WireGuard (keys on both sides), corosync |
| `oc` → Kubernetes API | client certificates (kubeconfig) or OAuth token |

**Secrets**

- Secrets live only in the CI environment.
- The deploy masks node addresses, admin networks and the domain in the
  public logs.
- State and plans are encrypted.
- Generated secrets stay on their host: Authentik's `.env` (0600) and
  the CA key on the helper.

**Supply chain**

- All downloads are pinned and checksum-verified: OpenTofu providers via
  the lock file, OKD archives, SCOS images, Helm, Go, the runner.
- Container images are pinned by digest.
- Actions are pinned to commit SHAs.
- KubeVirt installs only the pinned CSV.

**Runner**

The runner holds the pipeline key: root on every node. A runner
registered in a public repository can be targeted by any workflow that
runs there.

- Recommended: register it in a **private deployment repository** (a
  copy of this one, or one that checks it out at a pinned commit), or in
  an organisation runner group restricted to that repository's deploy
  workflow on `main`.
- In any case: the deploy runs only on `main` (job condition and
  environment rule), *Require approval for all external contributors*
  stays on, `main` is protected, and fork pull requests are never
  approved to run on it.

## Design notes

- **`okdctl` for the Proxmox side, OpenTofu for the guests**: joining a
  cluster, firewall and SDN need root. OpenTofu works with a token that
  cannot change them.
- **Root SSH for the pipeline**, restricted by `from=` to the runner.
  The Proxmox API cannot join nodes, and some container features
  (`keyctl` for Docker in Authentik) are root-only.
- **PXE instead of `fw_cfg`**: Ignition through QEMU arguments needs
  `root@pam`. Network boot works with the restricted token.
- **Fixed MAC addresses** (`02:4f:4b:` + VMID): dnsmasq knows a node
  before it exists, and a recreated VM keeps its address.
- **Authentik in its own container**: the login provider lives
  independently of OKD (no chicken-and-egg problem on a broken cluster),
  with its own database and backups.
- **One CA in Go** (`okdctl pki`): names and usages come from the
  policy, not from the signing request. Keys are made where they are
  used.
- **The helper owns the installer state** (`/opt/okd-install`). Marker
  files there tell later runs what is installed.

## Limitations

- etcd needs low write latency: every write waits for `fsync`
  (recommended below 10 ms at the 99th percentile). Consumer SSDs
  without power-loss protection (e.g. QLC drives) take far longer, so
  etcd reports slow requests (`etcdGRPCReadRequestsSlow`,
  `etcdHighFsyncDurations`), mostly under load such as a deploy.
  `OKD_ETCD_SPEED=Slower` (default) keeps the cluster stable on such
  disks; only SSDs with power-loss protection remove the cause. These
  alerts are deliberately not silenced.

- mTLS is not possible everywhere:
  - The Proxmox API has no client certificates (token over verified TLS
    instead).
  - The OKD OAuth server cannot present one to Authentik (back-channel
    endpoints restricted to the cluster nodes instead).
  - Authentik cannot verify one from nginx (nginx verifies Authentik's
    server certificate on the local connection).
  - PXE and the first Ignition fetch run over HTTP: the node has no
    certificate yet. They are limited to the node addresses instead.
- The OpenTofu state database on the runner has no TLS on purpose: it
  listens only on its Unix socket, with peer authentication.
- Proxmox node 1 is a single point: it hosts helper (DNS, DHCP, load
  balancer), Authentik, runner and the uplink.
- The cluster is reachable only through the helper (SSH jump, sshuttle).
  Publishing API or ingress is not part of this repository.
- The topology is fixed after the installation. Control plane nodes are
  never removed or replaced by a run.
- The revocation list is valid for one year. Every `okdctl auth revoke`
  renews it, a Deploy `apply` once half of it is used up: run a deploy at
  least twice a year.
- The first certificate of a node is approved by name (expected node,
  not yet registered, within the installation run): the bootstrap
  identity of OKD on platform `none` is shared, so it cannot be bound to
  the VM itself. Approval is scoped and recorded instead.
- Service certificates (database, Longhorn) are rotated by the deploy,
  not revoked; `okdctl auth revoke` is for people.
- A renewed Longhorn gRPC certificate (yearly) reaches `longhorn-manager`
  at once (restart); the instance managers load it when they restart.
  Restart them in a maintenance window, one node at a time (drain it
  first), before the old certificate expires.

## Development

```bash
export YAMLLINT_CONFIG_FILE="$PWD/lint/yamllint.yml"
export PATH="$(go -C go run ./cmd/okdctl tools install --dev | tr '\n' ':')$PATH"
(cd go && golangci-lint run ./... && go test -race ./...)
yamllint -s .
tofu fmt -check -recursive tofu
tofu -chdir=tofu init -backend=false && tofu -chdir=tofu validate
(cd tofu && tflint --init && tflint && tofu test)
(cd ansible && ansible-galaxy collection install -r requirements.yml -p .collections && ansible-lint)
```

| Path | Purpose |
|---|---|
| `go/` | `okdctl`: `internal/cli` (commands), `internal/pve` (API client, access, SDN, firewall), `internal/pki` (internal CA), `internal/csr` (approval policy), `internal/sshx`, `internal/tools` |
| `tofu/` | helper, Authentik and cluster VMs, inventory, tests (mocked providers) |
| `ansible/` | playbooks `pve.yml`, `site.yml`, `preflight.yml`, `install.yml`, `post-install.yml`, `decommission.yml`; roles `pve_host`, `guest_base`, `helper_base`, `pki`, `dnsmasq`, `webserver`, `okd_install`, `pxe`, `haproxy`, `authentik`, `admin_keys`, `longhorn`, `kubevirt`, `oidc`, `monitoring`, `etcd`, `acme` |
| `.github/workflows/` | `ci.yml`, `deploy.yml`, `release.yml` |
| `ci/gitlab-ci.yml` | GitLab CI fallback |

## License

[MIT](LICENSE)
