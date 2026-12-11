mock_provider "digitalocean" {
  override_during = plan
  mock_data "digitalocean_sizes" {
    defaults = {
      sizes = [{ slug = "s-1vcpu-2gb", regions = ["nyc3"], available = true, memory = 2048, price_monthly = 12 }]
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

run "parity_no_alerts" {
  command = plan
  variables {
    name            = jsondecode(file("../testdata/input-cases.json")).parity_no_alerts.name
    region          = jsondecode(file("../testdata/input-cases.json")).parity_no_alerts.region
    size            = jsondecode(file("../testdata/input-cases.json")).parity_no_alerts.size
    max_monthly_usd = jsondecode(file("../testdata/input-cases.json")).parity_no_alerts.max_monthly_usd
    admin_cidrs     = jsondecode(file("../testdata/input-cases.json")).parity_no_alerts.admin_cidrs
    ssh_public_key  = jsondecode(file("../testdata/input-cases.json")).parity_no_alerts.ssh_public_key
    overlay_cidr    = jsondecode(file("../testdata/input-cases.json")).parity_no_alerts.overlay_cidr
    alert_email     = jsondecode(file("../testdata/input-cases.json")).parity_no_alerts.alert_email
  }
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
    name            = jsondecode(file("../testdata/input-cases.json")).parity_with_alerts.name
    region          = jsondecode(file("../testdata/input-cases.json")).parity_with_alerts.region
    size            = jsondecode(file("../testdata/input-cases.json")).parity_with_alerts.size
    max_monthly_usd = jsondecode(file("../testdata/input-cases.json")).parity_with_alerts.max_monthly_usd
    admin_cidrs     = jsondecode(file("../testdata/input-cases.json")).parity_with_alerts.admin_cidrs
    ssh_public_key  = jsondecode(file("../testdata/input-cases.json")).parity_with_alerts.ssh_public_key
    overlay_cidr    = jsondecode(file("../testdata/input-cases.json")).parity_with_alerts.overlay_cidr
    alert_email     = jsondecode(file("../testdata/input-cases.json")).parity_with_alerts.alert_email
  }
  assert {
    condition     = output.hub_endpoint == "192.0.2.10:51820" && output.overlay_hub_address == "10.231.77.1"
    error_message = "Unexpected hub addresses."
  }
}

run "invalid_budget" {
  command = plan
  variables {
    name            = jsondecode(file("../testdata/input-cases.json")).invalid_budget.name
    region          = jsondecode(file("../testdata/input-cases.json")).invalid_budget.region
    size            = jsondecode(file("../testdata/input-cases.json")).invalid_budget.size
    max_monthly_usd = jsondecode(file("../testdata/input-cases.json")).invalid_budget.max_monthly_usd
    admin_cidrs     = jsondecode(file("../testdata/input-cases.json")).invalid_budget.admin_cidrs
    ssh_public_key  = jsondecode(file("../testdata/input-cases.json")).invalid_budget.ssh_public_key
    overlay_cidr    = jsondecode(file("../testdata/input-cases.json")).invalid_budget.overlay_cidr
    alert_email     = jsondecode(file("../testdata/input-cases.json")).invalid_budget.alert_email
  }
  expect_failures = [var.max_monthly_usd]
}

run "invalid_key" {
  command = plan
  variables {
    name            = jsondecode(file("../testdata/input-cases.json")).invalid_key.name
    region          = jsondecode(file("../testdata/input-cases.json")).invalid_key.region
    size            = jsondecode(file("../testdata/input-cases.json")).invalid_key.size
    max_monthly_usd = jsondecode(file("../testdata/input-cases.json")).invalid_key.max_monthly_usd
    admin_cidrs     = jsondecode(file("../testdata/input-cases.json")).invalid_key.admin_cidrs
    ssh_public_key  = jsondecode(file("../testdata/input-cases.json")).invalid_key.ssh_public_key
    overlay_cidr    = jsondecode(file("../testdata/input-cases.json")).invalid_key.overlay_cidr
    alert_email     = jsondecode(file("../testdata/input-cases.json")).invalid_key.alert_email
  }
  expect_failures = [var.ssh_public_key]
}

run "invalid_open_admin" {
  command = plan
  variables {
    name            = jsondecode(file("../testdata/input-cases.json")).invalid_open_admin.name
    region          = jsondecode(file("../testdata/input-cases.json")).invalid_open_admin.region
    size            = jsondecode(file("../testdata/input-cases.json")).invalid_open_admin.size
    max_monthly_usd = jsondecode(file("../testdata/input-cases.json")).invalid_open_admin.max_monthly_usd
    admin_cidrs     = jsondecode(file("../testdata/input-cases.json")).invalid_open_admin.admin_cidrs
    ssh_public_key  = jsondecode(file("../testdata/input-cases.json")).invalid_open_admin.ssh_public_key
    overlay_cidr    = jsondecode(file("../testdata/input-cases.json")).invalid_open_admin.overlay_cidr
    alert_email     = jsondecode(file("../testdata/input-cases.json")).invalid_open_admin.alert_email
  }
  expect_failures = [var.admin_cidrs]
}

run "invalid_noncanonical_admin" {
  command = plan
  variables {
    name            = jsondecode(file("../testdata/input-cases.json")).invalid_noncanonical_admin.name
    region          = jsondecode(file("../testdata/input-cases.json")).invalid_noncanonical_admin.region
    size            = jsondecode(file("../testdata/input-cases.json")).invalid_noncanonical_admin.size
    max_monthly_usd = jsondecode(file("../testdata/input-cases.json")).invalid_noncanonical_admin.max_monthly_usd
    admin_cidrs     = jsondecode(file("../testdata/input-cases.json")).invalid_noncanonical_admin.admin_cidrs
    ssh_public_key  = jsondecode(file("../testdata/input-cases.json")).invalid_noncanonical_admin.ssh_public_key
    overlay_cidr    = jsondecode(file("../testdata/input-cases.json")).invalid_noncanonical_admin.overlay_cidr
    alert_email     = jsondecode(file("../testdata/input-cases.json")).invalid_noncanonical_admin.alert_email
  }
  expect_failures = [var.admin_cidrs]
}

run "invalid_overlay" {
  command = plan
  variables {
    name            = jsondecode(file("../testdata/input-cases.json")).invalid_overlay.name
    region          = jsondecode(file("../testdata/input-cases.json")).invalid_overlay.region
    size            = jsondecode(file("../testdata/input-cases.json")).invalid_overlay.size
    max_monthly_usd = jsondecode(file("../testdata/input-cases.json")).invalid_overlay.max_monthly_usd
    admin_cidrs     = jsondecode(file("../testdata/input-cases.json")).invalid_overlay.admin_cidrs
    ssh_public_key  = jsondecode(file("../testdata/input-cases.json")).invalid_overlay.ssh_public_key
    overlay_cidr    = jsondecode(file("../testdata/input-cases.json")).invalid_overlay.overlay_cidr
    alert_email     = jsondecode(file("../testdata/input-cases.json")).invalid_overlay.alert_email
  }
  expect_failures = [var.overlay_cidr]
}

run "expensive_size" {
  command = plan
  variables {
    name            = jsondecode(file("../testdata/input-cases.json")).expensive_size.name
    region          = jsondecode(file("../testdata/input-cases.json")).expensive_size.region
    size            = jsondecode(file("../testdata/input-cases.json")).expensive_size.size
    max_monthly_usd = jsondecode(file("../testdata/input-cases.json")).expensive_size.max_monthly_usd
    admin_cidrs     = jsondecode(file("../testdata/input-cases.json")).expensive_size.admin_cidrs
    ssh_public_key  = jsondecode(file("../testdata/input-cases.json")).expensive_size.ssh_public_key
    overlay_cidr    = jsondecode(file("../testdata/input-cases.json")).expensive_size.overlay_cidr
    alert_email     = jsondecode(file("../testdata/input-cases.json")).expensive_size.alert_email
  }
  expect_failures = [digitalocean_tag.hub]
}

run "wrong_size" {
  command = plan
  variables {
    name            = jsondecode(file("../testdata/input-cases.json")).wrong_size.name
    region          = jsondecode(file("../testdata/input-cases.json")).wrong_size.region
    size            = jsondecode(file("../testdata/input-cases.json")).wrong_size.size
    max_monthly_usd = jsondecode(file("../testdata/input-cases.json")).wrong_size.max_monthly_usd
    admin_cidrs     = jsondecode(file("../testdata/input-cases.json")).wrong_size.admin_cidrs
    ssh_public_key  = jsondecode(file("../testdata/input-cases.json")).wrong_size.ssh_public_key
    overlay_cidr    = jsondecode(file("../testdata/input-cases.json")).wrong_size.overlay_cidr
    alert_email     = jsondecode(file("../testdata/input-cases.json")).wrong_size.alert_email
  }
  expect_failures = [digitalocean_tag.hub]
}

run "unavailable_size" {
  command = plan
  variables {
    name            = jsondecode(file("../testdata/input-cases.json")).unavailable_size.name
    region          = jsondecode(file("../testdata/input-cases.json")).unavailable_size.region
    size            = jsondecode(file("../testdata/input-cases.json")).unavailable_size.size
    max_monthly_usd = jsondecode(file("../testdata/input-cases.json")).unavailable_size.max_monthly_usd
    admin_cidrs     = jsondecode(file("../testdata/input-cases.json")).unavailable_size.admin_cidrs
    ssh_public_key  = jsondecode(file("../testdata/input-cases.json")).unavailable_size.ssh_public_key
    overlay_cidr    = jsondecode(file("../testdata/input-cases.json")).unavailable_size.overlay_cidr
    alert_email     = jsondecode(file("../testdata/input-cases.json")).unavailable_size.alert_email
  }
  override_data {
    target = data.digitalocean_sizes.hub
    values = { sizes = [{ slug = "s-1vcpu-2gb", regions = ["nyc3"], available = false, memory = 2048, price_monthly = 12 }] }
  }
  expect_failures = [digitalocean_tag.hub]
}

run "invalid_null_budget" {
  command = plan
  variables {
    name            = jsondecode(file("../testdata/input-cases.json")).invalid_null_budget.name
    region          = jsondecode(file("../testdata/input-cases.json")).invalid_null_budget.region
    size            = jsondecode(file("../testdata/input-cases.json")).invalid_null_budget.size
    max_monthly_usd = jsondecode(file("../testdata/input-cases.json")).invalid_null_budget.max_monthly_usd
    admin_cidrs     = jsondecode(file("../testdata/input-cases.json")).invalid_null_budget.admin_cidrs
    ssh_public_key  = jsondecode(file("../testdata/input-cases.json")).invalid_null_budget.ssh_public_key
    overlay_cidr    = jsondecode(file("../testdata/input-cases.json")).invalid_null_budget.overlay_cidr
    alert_email     = jsondecode(file("../testdata/input-cases.json")).invalid_null_budget.alert_email
  }
  expect_failures = [var.max_monthly_usd]
}

run "undersized" {
  command = plan
  variables {
    name            = jsondecode(file("../testdata/input-cases.json")).undersized.name
    region          = jsondecode(file("../testdata/input-cases.json")).undersized.region
    size            = jsondecode(file("../testdata/input-cases.json")).undersized.size
    max_monthly_usd = jsondecode(file("../testdata/input-cases.json")).undersized.max_monthly_usd
    admin_cidrs     = jsondecode(file("../testdata/input-cases.json")).undersized.admin_cidrs
    ssh_public_key  = jsondecode(file("../testdata/input-cases.json")).undersized.ssh_public_key
    overlay_cidr    = jsondecode(file("../testdata/input-cases.json")).undersized.overlay_cidr
    alert_email     = jsondecode(file("../testdata/input-cases.json")).undersized.alert_email
  }
  override_data {
    target = data.digitalocean_sizes.hub
    values = { sizes = [{ slug = "s-1vcpu-2gb", regions = ["nyc3"], available = true, memory = 1024, price_monthly = 12 }] }
  }
  expect_failures = [digitalocean_tag.hub]
}

run "wrong_region_size" {
  command = plan
  variables {
    name            = jsondecode(file("../testdata/input-cases.json")).wrong_region_size.name
    region          = jsondecode(file("../testdata/input-cases.json")).wrong_region_size.region
    size            = jsondecode(file("../testdata/input-cases.json")).wrong_region_size.size
    max_monthly_usd = jsondecode(file("../testdata/input-cases.json")).wrong_region_size.max_monthly_usd
    admin_cidrs     = jsondecode(file("../testdata/input-cases.json")).wrong_region_size.admin_cidrs
    ssh_public_key  = jsondecode(file("../testdata/input-cases.json")).wrong_region_size.ssh_public_key
    overlay_cidr    = jsondecode(file("../testdata/input-cases.json")).wrong_region_size.overlay_cidr
    alert_email     = jsondecode(file("../testdata/input-cases.json")).wrong_region_size.alert_email
  }
  override_data {
    target = data.digitalocean_sizes.hub
    values = { sizes = [{ slug = "s-1vcpu-2gb", regions = ["nyc1"], available = true, memory = 2048, price_monthly = 12 }] }
  }
  expect_failures = [digitalocean_tag.hub]
}

run "empty_size" {
  command = plan
  variables {
    name            = jsondecode(file("../testdata/input-cases.json")).empty_size.name
    region          = jsondecode(file("../testdata/input-cases.json")).empty_size.region
    size            = jsondecode(file("../testdata/input-cases.json")).empty_size.size
    max_monthly_usd = jsondecode(file("../testdata/input-cases.json")).empty_size.max_monthly_usd
    admin_cidrs     = jsondecode(file("../testdata/input-cases.json")).empty_size.admin_cidrs
    ssh_public_key  = jsondecode(file("../testdata/input-cases.json")).empty_size.ssh_public_key
    overlay_cidr    = jsondecode(file("../testdata/input-cases.json")).empty_size.overlay_cidr
    alert_email     = jsondecode(file("../testdata/input-cases.json")).empty_size.alert_email
  }
  override_data {
    target = data.digitalocean_sizes.hub
    values = { sizes = [] }
  }
  expect_failures = [digitalocean_tag.hub]
}

run "multiple_sizes" {
  command = plan
  variables {
    name            = jsondecode(file("../testdata/input-cases.json")).multiple_sizes.name
    region          = jsondecode(file("../testdata/input-cases.json")).multiple_sizes.region
    size            = jsondecode(file("../testdata/input-cases.json")).multiple_sizes.size
    max_monthly_usd = jsondecode(file("../testdata/input-cases.json")).multiple_sizes.max_monthly_usd
    admin_cidrs     = jsondecode(file("../testdata/input-cases.json")).multiple_sizes.admin_cidrs
    ssh_public_key  = jsondecode(file("../testdata/input-cases.json")).multiple_sizes.ssh_public_key
    overlay_cidr    = jsondecode(file("../testdata/input-cases.json")).multiple_sizes.overlay_cidr
    alert_email     = jsondecode(file("../testdata/input-cases.json")).multiple_sizes.alert_email
  }
  override_data {
    target = data.digitalocean_sizes.hub
    values = { sizes = [{ slug = "s-1vcpu-2gb", regions = ["nyc3"], available = true, memory = 2048, price_monthly = 12 }, { slug = "s-2vcpu-4gb", regions = ["nyc3"], available = true, memory = 2048, price_monthly = 12 }] }
  }
  expect_failures = [digitalocean_tag.hub]
}
