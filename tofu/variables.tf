################################################################################
# Connection and secrets (CI: environment secrets, never in the repository)
################################################################################

variable "pm_api_url" {
  description = "Proxmox API URL of node 1, e.g. https://pve1.example.com:8006/api2/json (okdctl ci deploy sets it)"
  type        = string
}

variable "pm_api_token_id" {
  description = "API token ID: a short-lived token okdctl ci deploy creates for the run"
  type        = string
}

variable "pm_api_token_secret" {
  description = "API token secret"
  type        = string
  sensitive   = true
}

variable "state_passphrase" {
  description = "Passphrase of the state encryption (at least 16 characters)"
  type        = string
  sensitive   = true

  validation {
    condition     = length(var.state_passphrase) >= 16
    error_message = "state_passphrase needs at least 16 characters."
  }
}

variable "ansible_ssh_key_file" {
  description = "Private key Ansible uses for the helper (its .pub is authorized there)"
  type        = string
}

variable "admin_ssh_keys" {
  description = "Public SSH keys of the administrators: root on the helper, user core on the cluster nodes"
  type        = list(string)
  default     = []
}

################################################################################
# Topology
################################################################################

variable "pve_nodes" {
  description = "Proxmox node names (okdctl ci deploy passes the cluster members in the order of PVE_NODES). The first is node 1: helper, runner, Authentik and the SNAT uplink live there."
  type        = list(string)

  validation {
    condition     = length(var.pve_nodes) >= 1 && alltrue([for n in var.pve_nodes : n != ""])
    error_message = "pve_nodes needs at least one node name."
  }
}

variable "topology" {
  description = "sno: one node runs control plane and workloads; ha: three control plane nodes and dedicated workers"
  type        = string
  default     = "ha"

  validation {
    condition     = contains(["sno", "ha"], var.topology)
    error_message = "topology must be sno or ha."
  }
}

variable "workers" {
  description = "Number of workers with topology ha (2 or 3; ingress and Longhorn need at least two)"
  type        = number
  default     = 2

  validation {
    condition     = contains([2, 3], var.workers)
    error_message = "workers must be 2 or 3."
  }
}

variable "bootstrap" {
  description = "Create the bootstrap node (ha only, during the installation; okdctl ci deploy decides)"
  type        = bool
  default     = false
}

################################################################################
# Networks (same values as okdctl --network/--uplink-network)
################################################################################

variable "okd_network" {
  description = "Cluster network (SDN VNet okdnet): helper .10, runner .11, Authentik .12, bootstrap .20, control plane .21+, workers .31+"
  type        = string
  default     = "10.10.10.0/24"

  validation {
    condition     = can(cidrhost(var.okd_network, 0)) && tonumber(split("/", var.okd_network)[1]) <= 25
    error_message = "okd_network must be an IPv4 network of /25 or larger."
  }
}

variable "uplink_network" {
  description = "Uplink network with SNAT (SDN VNet okdup): gateway .1 (the node), helper .10, runner .11"
  type        = string
  default     = "10.10.20.0/24"

  validation {
    condition     = can(cidrhost(var.uplink_network, 0)) && tonumber(split("/", var.uplink_network)[1]) <= 27
    error_message = "uplink_network must be an IPv4 network of /27 or larger."
  }
}

variable "upstream_dns" {
  description = "DNS servers the helper forwards to"
  type        = list(string)
  default     = ["9.9.9.9", "149.112.112.112"]
}

################################################################################
# Guests
################################################################################

variable "lxc_template" {
  description = "Debian 13 LXC template of helper and Authentik (okdctl pve apply downloads the latest one and prints it)"
  type        = string
  default     = "local:vztmpl/debian-13-standard_13.6-1_amd64.tar.zst"
}

variable "vm_storage" {
  description = "Storage for VM and container disks (on every node)"
  type        = string
  default     = "local-lvm"
}

variable "control_plane" {
  description = "Size of a control plane node with topology ha (OKD minimum: 4 vCPU, 16 GiB, 100 GB)"
  type        = object({ cores = number, memory = number, disk = number })
  default     = { cores = 4, memory = 16384, disk = 120 }
}

variable "worker" {
  description = "Size of a worker with topology ha; data_disk is the Longhorn disk (GB)"
  type        = object({ cores = number, memory = number, disk = number, data_disk = number })
  default     = { cores = 8, memory = 16384, disk = 120, data_disk = 200 }

  validation {
    condition     = var.worker.data_disk >= 10
    error_message = "Longhorn needs a data disk of at least 10 GB."
  }
}

variable "sno" {
  description = "Size of the single node with topology sno (OKD minimum: 8 vCPU, 16 GiB, 120 GB; KubeVirt and Longhorn want more); data_disk is the Longhorn disk (GB)"
  type        = object({ cores = number, memory = number, disk = number, data_disk = number })
  default     = { cores = 8, memory = 32768, disk = 120, data_disk = 200 }

  validation {
    condition     = var.sno.data_disk >= 10
    error_message = "Longhorn needs a data disk of at least 10 GB."
  }
}

variable "bootstrap_size" {
  description = "Size of the bootstrap node (topology ha)"
  type        = object({ cores = number, memory = number, disk = number })
  default     = { cores = 4, memory = 16384, disk = 120 }
}

variable "authentik" {
  description = "Size of the Authentik container (OIDC login provider)"
  type        = object({ cores = number, memory = number, disk = number })
  default     = { cores = 2, memory = 4096, disk = 20 }
}
