################################################################################
# Derived values: addresses, placement and the list of cluster VMs
################################################################################

locals {
  uplink_node = var.pve_nodes[0]
  okd_prefix  = split("/", var.okd_network)[1]
  up_prefix   = split("/", var.uplink_network)[1]

  helper_address    = cidrhost(var.okd_network, 10)
  helper_uplink     = cidrhost(var.uplink_network, 10)
  uplink_gateway    = cidrhost(var.uplink_network, 1)
  runner_address    = cidrhost(var.okd_network, 11)
  authentik_address = cidrhost(var.okd_network, 12)

  # Round robin over the Proxmox nodes in a fixed order: okd-master-01,
  # okd-master-02, okd-master-03, okd-worker-01, ... The single node and the bootstrap
  # node go to the second Proxmox node (node 1 already runs helper, runner
  # and Authentik).
  n           = length(var.pve_nodes)
  second_node = var.pve_nodes[min(1, local.n - 1)]
  ha          = var.topology == "ha"

  vms = merge(
    local.ha && var.bootstrap ? {
      okd-bootstrap = {
        role = "bootstrap", vmid = 10020, ip = cidrhost(var.okd_network, 20)
        node = local.second_node, size = var.bootstrap_size, data_disk = 0
      }
    } : {},
    local.ha ? {
      for i in range(3) : format("okd-master-%02d", i + 1) => {
        role = "control-plane", vmid = 10021 + i, ip = cidrhost(var.okd_network, 21 + i)
        node = var.pve_nodes[i % local.n], size = var.control_plane, data_disk = 0
      }
      } : {
      okd-master-01 = {
        role = "control-plane", vmid = 10021, ip = cidrhost(var.okd_network, 21)
        node = local.second_node, size = var.sno, data_disk = var.sno.data_disk
      }
    },
    local.ha ? {
      for i in range(var.workers) : format("okd-worker-%02d", i + 1) => {
        role = "worker", vmid = 10031 + i, ip = cidrhost(var.okd_network, 31 + i)
        node = var.pve_nodes[(3 + i) % local.n], size = var.worker, data_disk = var.worker.data_disk
      }
    } : {},
  )

  # Fixed, locally administered MAC address per VMID: dnsmasq knows the
  # node before it exists, and a recreated VM keeps its address.
  macs = { for name, vm in local.vms : name => format("02:4f:4b:%02x:%02x:%02x", 0, floor(vm.vmid / 256), vm.vmid % 256) }

  # The Ansible key is only accepted from the runner.
  ansible_pub_key_restricted = format("from=\"%s\" %s", local.runner_address,
  trimspace(file("${var.ansible_ssh_key_file}.pub")))
}

################################################################################
# Fail the plan early instead of timing out on every create
################################################################################

data "proxmox_virtual_environment_nodes" "all" {}

resource "terraform_data" "checks" {
  input = var.pve_nodes

  lifecycle {
    precondition {
      condition     = alltrue([for n in var.pve_nodes : contains(data.proxmox_virtual_environment_nodes.all.names, n)])
      error_message = "pve_nodes (${join(", ", var.pve_nodes)}) must be nodes of the cluster (${join(", ", data.proxmox_virtual_environment_nodes.all.names)})."
    }
  }
}
