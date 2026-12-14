################################################################################
# Helper container: router (NAT for the cluster network), DNS and DHCP
# (dnsmasq), PXE and Ignition files (nginx), load balancer (HAProxy) and
# the OKD installer
################################################################################

resource "proxmox_virtual_environment_container" "helper" {
  depends_on = [terraform_data.checks]

  node_name      = local.uplink_node
  vm_id          = 10010
  pool_id        = "okd"
  description    = "OKD helper: DNS, DHCP, PXE, load balancer, installer. Managed by OpenTofu."
  tags           = ["okd", "tofu"]
  unprivileged   = true
  start_on_boot  = true
  timeout_create = 600

  startup {
    order = 2
  }

  cpu {
    cores = 2
  }

  memory {
    dedicated = 2048
    swap      = 512
  }

  features {
    nesting = true
  }

  initialization {
    hostname = "okd-helper"

    user_account {
      keys = concat([local.ansible_pub_key_restricted], var.admin_ssh_keys)
    }

    # eth0: uplink (default route), eth1: cluster network.
    ip_config {
      ipv4 {
        address = "${local.helper_uplink}/${local.up_prefix}"
        gateway = local.uplink_gateway
      }
    }
    ip_config {
      ipv4 {
        address = "${local.helper_address}/${local.okd_prefix}"
      }
    }

    # dnsmasq on the helper itself first (it knows the cluster names);
    # before it is installed the resolver falls through to upstream.
    dns {
      servers = concat(["127.0.0.1"], var.upstream_dns)
    }
  }

  network_interface {
    name   = "eth0"
    bridge = "okdup"
  }

  network_interface {
    name   = "eth1"
    bridge = "okdnet"
    mtu    = 1370
  }

  operating_system {
    template_file_id = var.lxc_template
    type             = "debian"
  }

  disk {
    datastore_id = var.vm_storage
    size         = 30
  }

  # The installer state of the cluster lives on the helper: a newer
  # template applies to a rebuilt helper only ("tofu apply -replace"), and
  # key changes (they would replace it) are applied by Ansible instead.
  lifecycle {
    ignore_changes = [operating_system[0].template_file_id, initialization[0].user_account]
  }
}
