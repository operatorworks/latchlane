data "digitalocean_sizes" "hub" {
  filter {
    key    = "slug"
    values = [var.size]
  }
  filter {
    key    = "regions"
    values = [var.region]
  }
}

locals {
  size       = try(one(data.digitalocean_sizes.hub.sizes), null)
  hub        = try(cidrhost(var.overlay_cidr, 1), "")
  nft_policy = replace(replace(file("${path.module}/../nftables.conf.tmpl"), "@OVERLAY_CIDR@", var.overlay_cidr), "@OVERLAY_HUB@", local.hub)
  cloud_init = replace(replace(replace(replace(replace(file("${path.module}/../cloud-init.yaml.tmpl"), "@SSH_PUBLIC_KEY@", var.ssh_public_key), "@OVERLAY_CIDR@", var.overlay_cidr), "@OVERLAY_HUB@", local.hub), "@NFT_POLICY@", replace(chomp(local.nft_policy), "\n", "\n      ")), "@NFT_SHA256@", sha256(local.nft_policy))
}

resource "digitalocean_tag" "hub" {
  name = var.name
  lifecycle {
    precondition {
      condition     = try(local.size.slug == var.size && contains(local.size.regions, var.region) && local.size.available && local.size.memory >= 2048 && local.size.price_monthly > 0 && local.size.price_monthly <= var.max_monthly_usd, false)
      error_message = "Requested size must be available in the region with at least 2048 MiB and within the monthly budget."
    }
  }
}

resource "digitalocean_ssh_key" "admin" {
  name       = "${var.name}-admin"
  public_key = nonsensitive(var.ssh_public_key)
  depends_on = [digitalocean_tag.hub]
}

resource "digitalocean_firewall" "hub" {
  name = var.name
  tags = [digitalocean_tag.hub.name]
  inbound_rule {
    protocol         = "udp"
    port_range       = "51820"
    source_addresses = ["0.0.0.0/0"]
  }
  inbound_rule {
    protocol         = "tcp"
    port_range       = "22"
    source_addresses = var.admin_cidrs
  }
  dynamic "outbound_rule" {
    for_each = toset(["tcp", "udp", "icmp"])
    content {
      protocol              = outbound_rule.key
      port_range            = outbound_rule.key == "icmp" ? null : "1-65535"
      destination_addresses = ["0.0.0.0/0"]
    }
  }
}

resource "digitalocean_droplet" "hub" {
  name              = var.name
  region            = var.region
  size              = var.size
  image             = "ubuntu-24-04-x64"
  ipv6              = false
  public_networking = true
  monitoring        = true
  backups           = false
  tags              = [digitalocean_tag.hub.name]
  ssh_keys          = [digitalocean_ssh_key.admin.fingerprint]
  user_data         = nonsensitive(local.cloud_init)
  depends_on        = [digitalocean_firewall.hub]
}

resource "digitalocean_monitor_alert" "hub" {
  for_each    = var.alert_email == "" ? toset([]) : toset(["memory", "disk"])
  description = "Latchlane ${each.key} usage above 85%"
  type        = "v1/insights/droplet/${each.key}_utilization_percent"
  compare     = "GreaterThan"
  value       = 85
  window      = "5m"
  enabled     = true
  tags        = [digitalocean_tag.hub.name]
  alerts {
    email = [var.alert_email]
  }
}
