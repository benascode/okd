output "helper_address" {
  description = "Address of the helper on the cluster network"
  value       = local.helper_address
}

output "cluster_vms" {
  description = "Cluster VMs for okdctl cluster start"
  value = [for name, vm in local.vms : {
    name = name
    vmid = vm.vmid
    node = vm.node
    role = vm.role
  }]
}

output "authentik_container" {
  description = "Authentik container for okdctl (keyctl feature)"
  value = {
    vmid = proxmox_virtual_environment_container.authentik.vm_id
    node = proxmox_virtual_environment_container.authentik.node_name
  }
}

output "ansible_inventory" {
  description = "Ansible inventory of this state (okdctl ci deploy drains leaving workers with it)"
  value       = local_file.ansible_inventory.content
}
