data "digitalocean_sizes" "hub" {
  count = var.target == "new" ? 1 : 0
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
  size        = try(one(data.digitalocean_sizes.hub[0].sizes), null)
  hub         = try(cidrhost(var.overlay_cidr, 1), "")
  host_assets = var.target == "new" ? jsondecode(file("${path.module}/../host/assets.json")) : []
  host_files  = var.target == "new" ? join("\n", [for asset in local.host_assets : "  - path: ${asset.path}\n    permissions: '${asset.mode}'\n    encoding: b64\n    content: ${base64encode(replace(replace(file("${path.module}/../host/${asset.source}"), "@OVERLAY_CIDR@", var.overlay_cidr), "@OVERLAY_HUB@", local.hub))}"]) : ""
  hub_policy  = jsonencode({ overlay_cidr = var.overlay_cidr, interface = "wg0", port = 51820 })
  nft_policy  = replace(replace(file("${path.module}/../nftables.conf.tmpl"), "@OVERLAY_CIDR@", var.overlay_cidr), "@OVERLAY_HUB@", local.hub)
  cloud_init  = var.target == "existing" ? "" : replace(replace(replace(replace(replace(replace(file("${path.module}/../cloud-init.yaml.tmpl"), "@SSH_PUBLIC_KEY@", var.ssh_public_key), "@OWNER_SSH_PUBLIC_KEY@", var.owner_ssh_public_key), "@HOST_FILES@", local.host_files), "@HUB_POLICY@", local.hub_policy), "@NFT_POLICY@", replace(chomp(local.nft_policy), "\n", "\n      ")), "@NFT_SHA256@", sha256(local.nft_policy))
}

resource "digitalocean_tag" "hub" {
  count = var.target == "new" ? 1 : 0
  name  = var.name
  lifecycle {
    precondition {
      condition     = try(local.size.slug == var.size && contains(local.size.regions, var.region) && local.size.available && local.size.memory >= 2048 && local.size.price_monthly > 0 && local.size.price_monthly <= var.max_monthly_usd, false)
      error_message = "Requested size must be available in the region with at least 2048 MiB and within the monthly budget."
    }
  }
}

resource "digitalocean_ssh_key" "admin" {
  count      = var.target == "new" ? 1 : 0
  name       = "${var.name}-admin"
  public_key = var.owner_ssh_public_key
  depends_on = [digitalocean_tag.hub]
}

resource "digitalocean_firewall" "hub" {
  count = var.target == "new" ? 1 : 0
  name  = var.name
  tags  = [digitalocean_tag.hub[0].name]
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
  count             = var.target == "new" ? 1 : 0
  name              = var.name
  region            = var.region
  size              = var.size
  image             = "ubuntu-24-04-x64"
  ipv6              = false
  public_networking = true
  monitoring        = true
  backups           = false
  tags              = concat([digitalocean_tag.hub[0].name], var.extra_tags)
  ssh_keys          = [digitalocean_ssh_key.admin[0].fingerprint]
  user_data         = nonsensitive(local.cloud_init)
  depends_on        = [digitalocean_firewall.hub]
  lifecycle {
    precondition {
      condition     = length(local.cloud_init) < 60 * 1024
      error_message = "Cloud-init exceeds 60 KiB safety limit."
    }
  }
}

resource "digitalocean_monitor_alert" "hub" {
  for_each    = var.target == "existing" || var.alert_email == "" ? toset([]) : toset(["memory", "disk"])
  description = "Latchlane ${each.key} usage above 85%"
  type        = "v1/insights/droplet/${each.key}_utilization_percent"
  compare     = "GreaterThan"
  value       = 85
  window      = "5m"
  enabled     = true
  tags        = [digitalocean_tag.hub[0].name]
  alerts {
    email = [var.alert_email]
  }
}

data "digitalocean_droplet" "existing" {
  count = var.target == "existing" ? 1 : 0
  id    = tonumber(var.existing_droplet_id)
  lifecycle {
    postcondition {
      condition     = try(tostring(self.id) == var.existing_droplet_id && self.status == "active" && can(regex("^[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+$", self.ipv4_address)) && cidrhost("${self.ipv4_address}/32", 0) == self.ipv4_address && tonumber(split(".", self.ipv4_address)[0]) > 0 && split(".", self.ipv4_address)[0] != "127" && tonumber(split(".", self.ipv4_address)[0]) < 224 && !startswith(self.ipv4_address, "169.254."), false)
      error_message = "Existing droplet identity, state or public IPv4 is invalid."
    }
  }
}
