mock_provider "digitalocean" {
  override_during = plan
  mock_data "digitalocean_sizes" {
    defaults = {
      sizes = [merge(jsondecode(file("../testdata/size-responses.json")).default[0], { slug = jsondecode(file("../testdata/input-cases.json")).parity_no_alerts.size, regions = [jsondecode(file("../testdata/input-cases.json")).parity_no_alerts.region] })]
    }
  }
  mock_data "digitalocean_droplet" {
    defaults = jsondecode(file("../testdata/droplet-responses.json")).default
  }
  mock_resource "digitalocean_ssh_key" {
    defaults = { fingerprint = "synthetic-fingerprint" }
  }
  mock_resource "digitalocean_firewall" {
    defaults = { id = "fixture-firewall" }
  }
  mock_resource "digitalocean_droplet" {
    defaults = { id = "12345", ipv4_address = "192.0.2.10" }
  }
}

variables {
  name                 = jsondecode(file("../testdata/input-cases.json")).parity_defaults.name
  admin_cidrs          = jsondecode(file("../testdata/input-cases.json")).parity_defaults.admin_cidrs
  ssh_public_key       = jsondecode(file("../testdata/input-cases.json")).parity_defaults.ssh_public_key
  owner_ssh_public_key = jsondecode(file("../testdata/input-cases.json")).parity_defaults.owner_ssh_public_key
}

run "parity_defaults" {
  command = plan
}

run "parity_no_alerts" {
  command = plan
  assert {
    condition     = output.hub_endpoint == "192.0.2.10:51820" && output.overlay_hub_address == "10.231.77.1"
    error_message = "Unexpected hub addresses."
  }
  assert {
    condition     = toset([for filter in data.digitalocean_sizes.hub[0].filter : "${filter.key}:${join(",", filter.values)}"]) == toset(["slug:${var.size}", "regions:${var.region}"])
    error_message = "Size lookup must filter by the requested slug and region."
  }
}

run "parity_with_alerts" {
  command = plan
  variables {
    alert_email = jsondecode(file("../testdata/input-cases.json")).parity_with_alerts.alert_email
  }
  assert {
    condition     = output.hub_endpoint == "192.0.2.10:51820" && output.overlay_hub_address == "10.231.77.1"
    error_message = "Unexpected hub addresses."
  }
}

run "invalid_budget" {
  command = plan
  variables {
    max_monthly_usd = jsondecode(file("../testdata/input-cases.json")).invalid_budget.max_monthly_usd
  }
  expect_failures = [var.max_monthly_usd]
}

run "invalid_key" {
  command = plan
  variables {
    ssh_public_key = jsondecode(file("../testdata/input-cases.json")).invalid_key.ssh_public_key
  }
  expect_failures = [var.ssh_public_key]
}

run "invalid_open_admin" {
  command = plan
  variables {
    admin_cidrs = jsondecode(file("../testdata/input-cases.json")).invalid_open_admin.admin_cidrs
  }
  expect_failures = [var.admin_cidrs]
}

run "invalid_noncanonical_admin" {
  command = plan
  variables {
    admin_cidrs = jsondecode(file("../testdata/input-cases.json")).invalid_noncanonical_admin.admin_cidrs
  }
  expect_failures = [var.admin_cidrs]
}

run "invalid_overlay" {
  command = plan
  variables {
    overlay_cidr = jsondecode(file("../testdata/input-cases.json")).invalid_overlay.overlay_cidr
  }
  expect_failures = [var.overlay_cidr]
}

run "expensive_size" {
  command = plan
  variables {
    max_monthly_usd = jsondecode(file("../testdata/input-cases.json")).expensive_size.max_monthly_usd
  }
  expect_failures = [digitalocean_tag.hub]
}

run "wrong_size" {
  command = plan
  variables {
    size = jsondecode(file("../testdata/input-cases.json")).wrong_size.size
  }
  override_data {
    target = data.digitalocean_sizes.hub
    values = { sizes = [for response in jsondecode(file("../testdata/size-responses.json")).wrong_size : merge(jsondecode(file("../testdata/size-responses.json")).default[0], { slug = jsondecode(file("../testdata/input-cases.json")).wrong_size.size, regions = [jsondecode(file("../testdata/input-cases.json")).parity_no_alerts.region] }, response)] }
  }
  expect_failures = [digitalocean_tag.hub]
}

run "unavailable_size" {
  command = plan
  override_data {
    target = data.digitalocean_sizes.hub
    values = { sizes = [for response in jsondecode(file("../testdata/size-responses.json")).unavailable_size : merge(jsondecode(file("../testdata/size-responses.json")).default[0], { slug = jsondecode(file("../testdata/input-cases.json")).parity_no_alerts.size, regions = [jsondecode(file("../testdata/input-cases.json")).parity_no_alerts.region] }, response)] }
  }
  expect_failures = [digitalocean_tag.hub]
}

run "invalid_null_budget" {
  command = plan
  variables {
    max_monthly_usd = jsondecode(file("../testdata/input-cases.json")).invalid_null_budget.max_monthly_usd
  }
  expect_failures = [var.max_monthly_usd]
}

run "undersized" {
  command = plan
  override_data {
    target = data.digitalocean_sizes.hub
    values = { sizes = [for response in jsondecode(file("../testdata/size-responses.json")).undersized : merge(jsondecode(file("../testdata/size-responses.json")).default[0], { slug = jsondecode(file("../testdata/input-cases.json")).parity_no_alerts.size, regions = [jsondecode(file("../testdata/input-cases.json")).parity_no_alerts.region] }, response)] }
  }
  expect_failures = [digitalocean_tag.hub]
}

run "wrong_region_size" {
  command = plan
  override_data {
    target = data.digitalocean_sizes.hub
    values = { sizes = [for response in jsondecode(file("../testdata/size-responses.json")).wrong_region_size : merge(jsondecode(file("../testdata/size-responses.json")).default[0], { slug = jsondecode(file("../testdata/input-cases.json")).parity_no_alerts.size, regions = [jsondecode(file("../testdata/input-cases.json")).parity_no_alerts.region] }, response)] }
  }
  expect_failures = [digitalocean_tag.hub]
}

run "empty_size" {
  command = plan
  override_data {
    target = data.digitalocean_sizes.hub
    values = { sizes = [for response in jsondecode(file("../testdata/size-responses.json")).empty_size : merge(jsondecode(file("../testdata/size-responses.json")).default[0], { slug = jsondecode(file("../testdata/input-cases.json")).parity_no_alerts.size, regions = [jsondecode(file("../testdata/input-cases.json")).parity_no_alerts.region] }, response)] }
  }
  expect_failures = [digitalocean_tag.hub]
}

run "multiple_sizes" {
  command = plan
  override_data {
    target = data.digitalocean_sizes.hub
    values = { sizes = [for response in jsondecode(file("../testdata/size-responses.json")).multiple_sizes : merge(jsondecode(file("../testdata/size-responses.json")).default[0], { slug = jsondecode(file("../testdata/input-cases.json")).parity_no_alerts.size, regions = [jsondecode(file("../testdata/input-cases.json")).parity_no_alerts.region] }, response)] }
  }
  expect_failures = [digitalocean_tag.hub]
}

run "invalid_name" {
  command = plan
  variables {
    name = jsondecode(file("../testdata/input-cases.json")).invalid_name.name
  }
  expect_failures = [var.name]
}

run "invalid_region" {
  command = plan
  variables {
    region = jsondecode(file("../testdata/input-cases.json")).invalid_region.region
  }
  expect_failures = [var.region]
}

run "invalid_size" {
  command = plan
  variables {
    size = jsondecode(file("../testdata/input-cases.json")).invalid_size.size
  }
  expect_failures = [var.size]
}

run "invalid_alert_email" {
  command = plan
  variables {
    alert_email = jsondecode(file("../testdata/input-cases.json")).invalid_alert_email.alert_email
  }
  expect_failures = [var.alert_email]
}

run "invalid_admin_boundary" {
  command = plan
  variables {
    admin_cidrs = jsondecode(file("../testdata/input-cases.json")).invalid_admin_boundary.admin_cidrs
  }
  expect_failures = [var.admin_cidrs]
}

run "invalid_overlay_boundary" {
  command = plan
  variables {
    overlay_cidr = jsondecode(file("../testdata/input-cases.json")).invalid_overlay_boundary.overlay_cidr
  }
  expect_failures = [var.overlay_cidr]
}

run "parity_existing" {
  command = apply
  variables {
    owner_ssh_public_key = jsondecode(file("../testdata/input-cases.json")).parity_existing.owner_ssh_public_key
    target               = jsondecode(file("../testdata/input-cases.json")).parity_existing.target
    existing_droplet_id  = jsondecode(file("../testdata/input-cases.json")).parity_existing.existing_droplet_id
  }
}

run "parity_extra_tags" {
  command = plan
  variables {
    extra_tags = jsondecode(file("../testdata/input-cases.json")).parity_extra_tags.extra_tags
  }
}

run "invalid_target" {
  command = plan
  variables {
    target = jsondecode(file("../testdata/input-cases.json")).invalid_target.target
  }
  expect_failures = [var.target]
}

run "invalid_missing_owner" {
  command = plan
  variables {
    owner_ssh_public_key = jsondecode(file("../testdata/input-cases.json")).invalid_missing_owner.owner_ssh_public_key
  }
  expect_failures = [var.owner_ssh_public_key]
}

run "invalid_same_owner" {
  command = plan
  variables {
    owner_ssh_public_key = jsondecode(file("../testdata/input-cases.json")).invalid_same_owner.owner_ssh_public_key
  }
  expect_failures = [var.owner_ssh_public_key]
}

run "invalid_new_id" {
  command = plan
  variables {
    existing_droplet_id = jsondecode(file("../testdata/input-cases.json")).invalid_new_id.existing_droplet_id
  }
  expect_failures = [var.existing_droplet_id]
}

run "invalid_existing_id" {
  command = plan
  variables {
    owner_ssh_public_key = jsondecode(file("../testdata/input-cases.json")).invalid_existing_id.owner_ssh_public_key
    target               = jsondecode(file("../testdata/input-cases.json")).invalid_existing_id.target
    existing_droplet_id  = jsondecode(file("../testdata/input-cases.json")).invalid_existing_id.existing_droplet_id
  }
  expect_failures = [var.existing_droplet_id]
}

run "invalid_existing_id_bound" {
  command = plan
  variables {
    owner_ssh_public_key = jsondecode(file("../testdata/input-cases.json")).invalid_existing_id_bound.owner_ssh_public_key
    target               = jsondecode(file("../testdata/input-cases.json")).invalid_existing_id_bound.target
    existing_droplet_id  = jsondecode(file("../testdata/input-cases.json")).invalid_existing_id_bound.existing_droplet_id
  }
  expect_failures = [var.existing_droplet_id]
}

run "invalid_existing_owner" {
  command = plan
  variables {
    target              = jsondecode(file("../testdata/input-cases.json")).invalid_existing_owner.target
    existing_droplet_id = jsondecode(file("../testdata/input-cases.json")).invalid_existing_owner.existing_droplet_id
  }
  expect_failures = [var.owner_ssh_public_key]
}

run "invalid_existing_alert" {
  command = plan
  variables {
    alert_email          = jsondecode(file("../testdata/input-cases.json")).invalid_existing_alert.alert_email
    owner_ssh_public_key = jsondecode(file("../testdata/input-cases.json")).invalid_existing_alert.owner_ssh_public_key
    target               = jsondecode(file("../testdata/input-cases.json")).invalid_existing_alert.target
    existing_droplet_id  = jsondecode(file("../testdata/input-cases.json")).invalid_existing_alert.existing_droplet_id
  }
  expect_failures = [var.alert_email]
}

run "invalid_existing_tags" {
  command = plan
  variables {
    owner_ssh_public_key = jsondecode(file("../testdata/input-cases.json")).invalid_existing_tags.owner_ssh_public_key
    target               = jsondecode(file("../testdata/input-cases.json")).invalid_existing_tags.target
    existing_droplet_id  = jsondecode(file("../testdata/input-cases.json")).invalid_existing_tags.existing_droplet_id
    extra_tags           = jsondecode(file("../testdata/input-cases.json")).invalid_existing_tags.extra_tags
  }
  expect_failures = [var.extra_tags]
}

run "invalid_duplicate_tags" {
  command = plan
  variables {
    extra_tags = jsondecode(file("../testdata/input-cases.json")).invalid_duplicate_tags.extra_tags
  }
  expect_failures = [var.extra_tags]
}

run "invalid_hub_tag" {
  command = plan
  variables {
    extra_tags = jsondecode(file("../testdata/input-cases.json")).invalid_hub_tag.extra_tags
  }
  expect_failures = [var.extra_tags]
}

run "invalid_null_tags" {
  command = plan
  variables {
    extra_tags = jsondecode(file("../testdata/input-cases.json")).invalid_null_tags.extra_tags
  }
  expect_failures = [var.extra_tags]
}

run "inactive" {
  command = plan
  variables {
    target               = jsondecode(file("../testdata/input-cases.json")).inactive.target
    existing_droplet_id  = jsondecode(file("../testdata/input-cases.json")).inactive.existing_droplet_id
    owner_ssh_public_key = jsondecode(file("../testdata/input-cases.json")).inactive.owner_ssh_public_key
  }
  override_data {
    target = data.digitalocean_droplet.existing[0]
    values = merge(jsondecode(file("../testdata/droplet-responses.json")).default, jsondecode(file("../testdata/droplet-responses.json")).inactive)
  }
  expect_failures = [data.digitalocean_droplet.existing]
}

run "missing_ipv4" {
  command = plan
  variables {
    target               = jsondecode(file("../testdata/input-cases.json")).missing_ipv4.target
    existing_droplet_id  = jsondecode(file("../testdata/input-cases.json")).missing_ipv4.existing_droplet_id
    owner_ssh_public_key = jsondecode(file("../testdata/input-cases.json")).missing_ipv4.owner_ssh_public_key
  }
  override_data {
    target = data.digitalocean_droplet.existing[0]
    values = merge(jsondecode(file("../testdata/droplet-responses.json")).default, jsondecode(file("../testdata/droplet-responses.json")).missing_ipv4)
  }
  expect_failures = [data.digitalocean_droplet.existing]
}

run "multicast" {
  command = plan
  variables {
    target               = jsondecode(file("../testdata/input-cases.json")).multicast.target
    existing_droplet_id  = jsondecode(file("../testdata/input-cases.json")).multicast.existing_droplet_id
    owner_ssh_public_key = jsondecode(file("../testdata/input-cases.json")).multicast.owner_ssh_public_key
  }
  override_data {
    target = data.digitalocean_droplet.existing[0]
    values = merge(jsondecode(file("../testdata/droplet-responses.json")).default, jsondecode(file("../testdata/droplet-responses.json")).multicast)
  }
  expect_failures = [data.digitalocean_droplet.existing]
}

run "loopback" {
  command = plan
  variables {
    target               = jsondecode(file("../testdata/input-cases.json")).loopback.target
    existing_droplet_id  = jsondecode(file("../testdata/input-cases.json")).loopback.existing_droplet_id
    owner_ssh_public_key = jsondecode(file("../testdata/input-cases.json")).loopback.owner_ssh_public_key
  }
  override_data {
    target = data.digitalocean_droplet.existing[0]
    values = merge(jsondecode(file("../testdata/droplet-responses.json")).default, jsondecode(file("../testdata/droplet-responses.json")).loopback)
  }
  expect_failures = [data.digitalocean_droplet.existing]
}

run "zero_first" {
  command = plan
  variables {
    target               = jsondecode(file("../testdata/input-cases.json")).zero_first.target
    existing_droplet_id  = jsondecode(file("../testdata/input-cases.json")).zero_first.existing_droplet_id
    owner_ssh_public_key = jsondecode(file("../testdata/input-cases.json")).zero_first.owner_ssh_public_key
  }
  override_data {
    target = data.digitalocean_droplet.existing[0]
    values = merge(jsondecode(file("../testdata/droplet-responses.json")).default, { ipv4_address = join(".", jsondecode(file("../testdata/droplet-responses.json")).zero_first.ipv4_octets) })
  }
  expect_failures = [data.digitalocean_droplet.existing]
}

run "reserved_first" {
  command = plan
  variables {
    target               = jsondecode(file("../testdata/input-cases.json")).reserved_first.target
    existing_droplet_id  = jsondecode(file("../testdata/input-cases.json")).reserved_first.existing_droplet_id
    owner_ssh_public_key = jsondecode(file("../testdata/input-cases.json")).reserved_first.owner_ssh_public_key
  }
  override_data {
    target = data.digitalocean_droplet.existing[0]
    values = merge(jsondecode(file("../testdata/droplet-responses.json")).default, { ipv4_address = join(".", jsondecode(file("../testdata/droplet-responses.json")).reserved_first.ipv4_octets) })
  }
  expect_failures = [data.digitalocean_droplet.existing]
}

run "invalid_native_id_kind" {
  command = plan
  variables {
    target               = jsondecode(file("../testdata/input-cases.json")).invalid_native_id_kind.target
    existing_droplet_id  = jsondecode(file("../testdata/input-cases.json")).invalid_native_id_kind.existing_droplet_id
    owner_ssh_public_key = jsondecode(file("../testdata/input-cases.json")).invalid_native_id_kind.owner_ssh_public_key
  }
  expect_failures = [var.existing_droplet_id]
}

run "invalid_native_tags_kind" {
  command = plan
  variables {
    extra_tags = jsondecode(file("../testdata/input-cases.json")).invalid_native_tags_kind.extra_tags
  }
  expect_failures = [var.extra_tags]
}

run "invalid_native_mixed_tags_kind" {
  command = plan
  variables {
    extra_tags = jsondecode(file("../testdata/input-cases.json")).invalid_native_mixed_tags_kind.extra_tags
  }
  expect_failures = [var.extra_tags]
}

run "invalid_native_name_kind" {
  command = plan
  variables {
    name = jsondecode(file("../testdata/input-cases.json")).invalid_native_name_kind.name
  }
  expect_failures = [var.name]
}

run "invalid_native_size_kind" {
  command = plan
  variables {
    size = jsondecode(file("../testdata/input-cases.json")).invalid_native_size_kind.size
  }
  expect_failures = [var.size]
}

run "invalid_native_budget_kind" {
  command = plan
  variables {
    max_monthly_usd = jsondecode(file("../testdata/input-cases.json")).invalid_native_budget_kind.max_monthly_usd
  }
  expect_failures = [var.max_monthly_usd]
}

run "parity_deployment_overlay" {
  command = plan
  variables {
    overlay_cidr = jsondecode(file("../testdata/input-cases.json")).parity_deployment_overlay.overlay_cidr
  }
  assert {
    condition     = output.overlay_hub_address == "10.77.0.1" && strcontains(local.host_files, base64encode(replace(replace(file("../host/latchlane.nft.tmpl"), "@OVERLAY_CIDR@", "10.77.0.0/24"), "@OVERLAY_HUB@", "10.77.0.1")))
    error_message = "Deployment overlay address and rendered policy must use the explicit range."
  }
}

run "invalid_tag_hub_case" {
  command = plan
  variables {
    extra_tags = jsondecode(file("../testdata/input-cases.json")).invalid_tag_hub_case.extra_tags
  }
  expect_failures = [var.extra_tags]
}

run "invalid_tag_duplicate_case" {
  command = plan
  variables {
    extra_tags = jsondecode(file("../testdata/input-cases.json")).invalid_tag_duplicate_case.extra_tags
  }
  expect_failures = [var.extra_tags]
}

run "parity_tag_mixed_case" {
  command = plan
  variables {
    extra_tags = jsondecode(file("../testdata/input-cases.json")).parity_tag_mixed_case.extra_tags
  }
}
