mock_provider "digitalocean" {
  override_during = plan
  mock_data "digitalocean_sizes" {
    defaults = {
      sizes = [merge(jsondecode(file("../testdata/size-responses.json")).default[0], { slug = jsondecode(file("../testdata/input-cases.json")).parity_no_alerts.size, regions = [jsondecode(file("../testdata/input-cases.json")).parity_no_alerts.region] })]
    }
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
  name           = jsondecode(file("../testdata/input-cases.json")).parity_defaults.name
  admin_cidrs    = jsondecode(file("../testdata/input-cases.json")).parity_defaults.admin_cidrs
  ssh_public_key = jsondecode(file("../testdata/input-cases.json")).parity_defaults.ssh_public_key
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
    condition     = toset([for filter in data.digitalocean_sizes.hub.filter : "${filter.key}:${join(",", filter.values)}"]) == toset(["slug:${var.size}", "regions:${var.region}"])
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
    values = { sizes = [for response in jsondecode(file("../testdata/size-responses.json")).wrong_size : merge(jsondecode(file("../testdata/size-responses.json")).default[0], { slug = jsondecode(file("../testdata/input-cases.json")).wrong_size.size, regions = [jsondecode(file("../testdata/input-cases.json")).wrong_size.region] }, response)] }
  }
  expect_failures = [digitalocean_tag.hub]
}

run "unavailable_size" {
  command = plan
  override_data {
    target = data.digitalocean_sizes.hub
    values = { sizes = [for response in jsondecode(file("../testdata/size-responses.json")).unavailable_size : merge(jsondecode(file("../testdata/size-responses.json")).default[0], { slug = jsondecode(file("../testdata/input-cases.json")).unavailable_size.size, regions = [jsondecode(file("../testdata/input-cases.json")).unavailable_size.region] }, response)] }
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
    values = { sizes = [for response in jsondecode(file("../testdata/size-responses.json")).undersized : merge(jsondecode(file("../testdata/size-responses.json")).default[0], { slug = jsondecode(file("../testdata/input-cases.json")).undersized.size, regions = [jsondecode(file("../testdata/input-cases.json")).undersized.region] }, response)] }
  }
  expect_failures = [digitalocean_tag.hub]
}

run "wrong_region_size" {
  command = plan
  override_data {
    target = data.digitalocean_sizes.hub
    values = { sizes = [for response in jsondecode(file("../testdata/size-responses.json")).wrong_region_size : merge(jsondecode(file("../testdata/size-responses.json")).default[0], { slug = jsondecode(file("../testdata/input-cases.json")).wrong_region_size.size, regions = [jsondecode(file("../testdata/input-cases.json")).wrong_region_size.region] }, response)] }
  }
  expect_failures = [digitalocean_tag.hub]
}

run "empty_size" {
  command = plan
  override_data {
    target = data.digitalocean_sizes.hub
    values = { sizes = [for response in jsondecode(file("../testdata/size-responses.json")).empty_size : merge(jsondecode(file("../testdata/size-responses.json")).default[0], { slug = jsondecode(file("../testdata/input-cases.json")).empty_size.size, regions = [jsondecode(file("../testdata/input-cases.json")).empty_size.region] }, response)] }
  }
  expect_failures = [digitalocean_tag.hub]
}

run "multiple_sizes" {
  command = plan
  override_data {
    target = data.digitalocean_sizes.hub
    values = { sizes = [for response in jsondecode(file("../testdata/size-responses.json")).multiple_sizes : merge(jsondecode(file("../testdata/size-responses.json")).default[0], { slug = jsondecode(file("../testdata/input-cases.json")).multiple_sizes.size, regions = [jsondecode(file("../testdata/input-cases.json")).multiple_sizes.region] }, response)] }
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
