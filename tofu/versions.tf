################################################################################
# OpenTofu, providers, state backend and state encryption
################################################################################

terraform {
  required_version = ">= 1.13.0, < 2.0.0"

  required_providers {
    proxmox = {
      source  = "bpg/proxmox"
      version = "0.126.0"
    }
    # Writes the generated Ansible inventory.
    local = {
      source  = "hashicorp/local"
      version = "2.9.1"
    }
  }

  # State lives in PostgreSQL on the runner container (okdctl pve
  # state-db), locked with advisory locks. The connection string comes from
  # PG_CONN_STR: a Unix socket with peer authentication, no password.
  backend "pg" {
    schema_name = "okd"
  }

  # State and plans are encrypted before they leave OpenTofu; the
  # passphrase (secret STATE_PASSPHRASE, at least 16 characters) never
  # reaches the runner's disk or the database.
  encryption {
    key_provider "pbkdf2" "state" {
      passphrase = var.state_passphrase
    }
    method "aes_gcm" "state" {
      keys = key_provider.pbkdf2.state
    }
    state {
      method   = method.aes_gcm.state
      enforced = true
    }
    plan {
      method   = method.aes_gcm.state
      enforced = true
    }
  }
}
