################################################################################
# SSH host key of the helper (Ansible: StrictHostKeyChecking=accept-new)
################################################################################

locals {
  known_hosts_file = pathexpand("~/.ssh/known_hosts_okd")
}

# A recreated container has a new host key: forget the old one, so Ansible
# learns the new key once instead of failing (or ignoring keys).
resource "terraform_data" "forget_host_key" {
  for_each = {
    helper    = { id = proxmox_virtual_environment_container.helper.id, address = local.helper_address }
    authentik = { id = proxmox_virtual_environment_container.authentik.id, address = local.authentik_address }
  }
  triggers_replace = [each.value.id, each.value.address]

  provisioner "local-exec" {
    # No file yet is fine; any other failure stops the apply.
    command = "[ ! -e \"$FILE\" ] || ssh-keygen -R \"$ADDRESS\" -f \"$FILE\" >/dev/null"
    environment = {
      ADDRESS = each.value.address
      FILE    = local.known_hosts_file
    }
  }
}
