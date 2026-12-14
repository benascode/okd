################################################################################
# Authentik container: OIDC login provider of the cluster, kept outside of
# OKD so the login works while the cluster is installed or broken.
# Docker in an unprivileged container needs the keyctl feature, which only
# root@pam may set: okdctl ci deploy adds it (as root over SSH) after
# OpenTofu created the container.
################################################################################

resource "proxmox_virtual_environment_container" "authentik" {
  depends_on = [terraform_data.checks]

  node_name      = local.uplink_node
  vm_id          = 10012
  pool_id        = "okd"
  description    = "OKD login provider (Authentik). Managed by OpenTofu."
  tags           = ["okd", "tofu"]
  unprivileged   = true
  start_on_boot  = true
  timeout_create = 600

  startup {
    order = 3
  }

  cpu {
    cores = var.authentik.cores
  }

  memory {
    dedicated = var.authentik.memory
    swap      = 512
  }

  features {
    nesting = true
  }

  initialization {
    hostname = "okd-auth"

    user_account {
      keys = concat([local.ansible_pub_key_restricted], var.admin_ssh_keys)
    }

    # Only on the cluster network; the helper routes (NAT) and resolves.
    ip_config {
      ipv4 {
        address = "${local.authentik_address}/${local.okd_prefix}"
        gateway = local.helper_address
      }
    }

    dns {
      servers = [local.helper_address]
    }
  }

  network_interface {
    name   = "eth0"
    bridge = "okdnet"
    mtu    = 1370
  }

  operating_system {
    template_file_id = var.lxc_template
    type             = "debian"
  }

  disk {
    datastore_id = var.vm_storage
    size         = var.authentik.disk
  }

  # The Authentik database lives here: a newer template applies to a
  # rebuilt container only; keys come from Ansible; keyctl from okdctl.
  lifecycle {
    ignore_changes = [operating_system[0].template_file_id, initialization[0].user_account, features]
  }
}
