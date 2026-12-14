# Unit tests for placement, addresses and the generated Ansible inventory.
# The providers are mocked, nothing is contacted.

mock_provider "proxmox" {
  mock_data "proxmox_virtual_environment_nodes" {
    defaults = {
      names = ["pve-a", "pve-b"]
    }
  }
}
mock_provider "local" {}

variables {
  pm_api_url           = "https://pve.example.invalid:8006/api2/json"
  pm_api_token_id      = "test@pve!test"
  pm_api_token_secret  = "not-a-secret"
  state_passphrase     = "not-a-secret-passphrase"
  ansible_ssh_key_file = "tests/fixtures/test_key"
  pve_nodes            = ["pve-a", "pve-b"]
}

run "ha_default" {
  command = apply

  assert {
    condition     = length(proxmox_virtual_environment_vm.node) == 5
    error_message = "3 control plane nodes and 2 workers expected (no bootstrap by default)"
  }

  assert {
    condition = [for k in ["okd-master-01", "okd-master-02", "okd-master-03", "okd-worker-01", "okd-worker-02"] :
    proxmox_virtual_environment_vm.node[k].node_name] == ["pve-a", "pve-b", "pve-a", "pve-b", "pve-a"]
    error_message = "round robin placement over the Proxmox nodes expected"
  }

  assert {
    condition     = proxmox_virtual_environment_vm.node["okd-worker-02"].vm_id == 10032 && proxmox_virtual_environment_vm.node["okd-master-01"].vm_id == 10021
    error_message = "VMIDs changed"
  }

  assert {
    condition     = length(proxmox_virtual_environment_vm.node["okd-worker-01"].disk) == 2 && length(proxmox_virtual_environment_vm.node["okd-master-01"].disk) == 1
    error_message = "only workers get the Longhorn data disk"
  }

  assert {
    condition     = proxmox_virtual_environment_vm.node["okd-master-01"].started == false
    error_message = "VMs must be created powered off"
  }

  assert {
    condition     = proxmox_virtual_environment_container.helper.node_name == "pve-a" && proxmox_virtual_environment_container.authentik.node_name == "pve-a"
    error_message = "helper and Authentik belong on node 1"
  }

  assert {
    condition     = proxmox_virtual_environment_container.helper.initialization[0].ip_config[1].ipv4[0].address == "10.10.10.10/24"
    error_message = "helper address on the cluster network"
  }

  assert {
    condition     = proxmox_virtual_environment_container.authentik.initialization[0].ip_config[0].ipv4[0].gateway == "10.10.10.10"
    error_message = "Authentik routes through the helper"
  }

  assert {
    condition     = startswith(proxmox_virtual_environment_container.helper.initialization[0].user_account[0].keys[0], "from=\"10.10.10.11\" ")
    error_message = "the Ansible key must be restricted to the runner"
  }

  assert {
    condition     = strcontains(local_file.ansible_inventory.content, "10.10.10.31") && strcontains(local_file.ansible_inventory.content, "02:4f:4b:00:27:2f")
    error_message = "inventory must list node addresses and the MAC address derived from the VMID"
  }
}

run "ha_three_workers_three_nodes_bootstrap" {
  command = plan

  override_data {
    target = data.proxmox_virtual_environment_nodes.all
    values = {
      names = ["pve-a", "pve-b", "pve-c"]
    }
  }

  variables {
    pve_nodes      = ["pve-a", "pve-b", "pve-c"]
    workers        = 3
    bootstrap      = true
    okd_network    = "172.16.50.0/24"
    uplink_network = "172.16.60.0/24"
  }

  assert {
    condition = [for k in ["okd-master-01", "okd-master-02", "okd-master-03", "okd-worker-01", "okd-worker-02", "okd-worker-03"] :
    local.vms[k].node] == ["pve-a", "pve-b", "pve-c", "pve-a", "pve-b", "pve-c"]
    error_message = "one control plane node and one worker per Proxmox node expected"
  }

  assert {
    condition     = local.vms["okd-bootstrap"].node == "pve-b" && local.vms["okd-bootstrap"].ip == "172.16.50.20"
    error_message = "bootstrap on the second node, address from okd_network"
  }

  assert {
    condition     = proxmox_virtual_environment_container.helper.initialization[0].ip_config[0].ipv4[0].gateway == "172.16.60.1"
    error_message = "uplink gateway must follow uplink_network"
  }
}

run "sno" {
  command = plan

  variables {
    topology  = "sno"
    bootstrap = true
  }

  assert {
    condition     = keys(local.vms) == ["okd-master-01"]
    error_message = "sno: exactly one node, never a bootstrap node"
  }

  assert {
    condition     = local.vms["okd-master-01"].node == "pve-b" && local.vms["okd-master-01"].size.memory == 32768 && local.vms["okd-master-01"].data_disk == 200
    error_message = "sno: on the second Proxmox node, with its size and the Longhorn disk"
  }
}

run "rejects_one_worker" {
  command = plan

  variables {
    workers = 1
  }

  expect_failures = [var.workers]
}

run "rejects_unknown_topology" {
  command = plan

  variables {
    topology = "compact"
  }

  expect_failures = [var.topology]
}
