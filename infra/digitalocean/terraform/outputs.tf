output "hub_public_ipv4" {
  value = digitalocean_droplet.hub.ipv4_address
}
output "hub_endpoint" {
  value = "${digitalocean_droplet.hub.ipv4_address}:51820"
}
output "droplet_id" {
  value = tostring(digitalocean_droplet.hub.id)
}
output "firewall_id" {
  value = digitalocean_firewall.hub.id
}
output "overlay_hub_address" {
  value = local.hub
}
