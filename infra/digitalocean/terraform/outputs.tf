output "hub_public_ipv4" {
  value = local.public_ipv4
}
output "hub_endpoint" {
  value = "${local.public_ipv4}:51820"
}
output "droplet_id" {
  value = var.target == "existing" ? tostring(data.digitalocean_droplet.existing[0].id) : tostring(digitalocean_droplet.hub[0].id)
}
output "firewall_id" {
  value = var.target == "existing" ? "" : digitalocean_firewall.hub[0].id
}
output "overlay_hub_address" {
  value = local.hub
}

locals {
  public_ipv4 = var.target == "existing" ? data.digitalocean_droplet.existing[0].ipv4_address : digitalocean_droplet.hub[0].ipv4_address
}
