################################################################################
# Provider configuration
################################################################################

provider "proxmox" {
  endpoint  = var.pm_api_url
  api_token = "${var.pm_api_token_id}=${var.pm_api_token_secret}"
  # The runner trusts the Proxmox root CA (okdctl pve bootstrap), so the
  # API certificate is verified.
  insecure = false
}
