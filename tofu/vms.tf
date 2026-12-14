################################################################################
# Cluster VMs: empty disks, network boot (iPXE from the helper) installs
# SCOS with the Ignition config of the role; afterwards they boot from disk
################################################################################

resource "proxmox_virtual_environment_vm" "node" {
  for_each   = local.vms
  depends_on = [terraform_data.checks]

  name        = each.key
  node_name   = each.value.node
  vm_id       = each.value.vmid
  pool_id     = "okd"
  description = "OKD ${each.value.role} node. Managed by OpenTofu."
  tags        = ["okd", "tofu", each.value.role]
  on_boot     = true
  # Created powered off: the helper must know the MAC address (DHCP)
  # first; "okdctl cluster start" powers the VMs on.
  started         = false
  stop_on_destroy = true
  # Disk first: an empty disk falls through to the network boot, an
  # installed one boots SCOS.
  boot_order    = ["virtio0", "net0"]
  scsi_hardware = "virtio-scsi-single"

  cpu {
    cores = each.value.size.cores
    type  = "host"
  }

  memory {
    dedicated = each.value.size.memory
  }

  disk {
    datastore_id = var.vm_storage
    interface    = "virtio0"
    size         = each.value.size.disk
    file_format  = "raw"
    discard      = "on"
    iothread     = true
  }

  # Longhorn data disk (workers, or the single node).
  dynamic "disk" {
    for_each = each.value.data_disk > 0 ? [each.value.data_disk] : []
    content {
      datastore_id = var.vm_storage
      interface    = "virtio1"
      size         = disk.value
      file_format  = "raw"
      discard      = "on"
      iothread     = true
    }
  }

  network_device {
    bridge      = "okdnet"
    model       = "virtio"
    mac_address = local.macs[each.key]
    # 1: take the MTU of the VNet (1370, VXLAN inside WireGuard).
    mtu = 1
  }

  operating_system {
    type = "l26"
  }

  serial_device {}

  lifecycle {
    # Power state belongs to okdctl and the cluster, not to OpenTofu.
    # pool_id: set when the VM is created; bpg/proxmox does not read the
    # pool of a VM back from Proxmox VE 9 and would add it again on every
    # run ("already a pool member").
    ignore_changes = [started, pool_id]
  }
}
