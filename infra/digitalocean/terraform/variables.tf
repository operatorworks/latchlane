variable "name" {
  type     = string
  nullable = false
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,39}[a-z0-9]$", var.name))
    error_message = "Specify a DNS label of 3 to 41 characters starting with a lowercase letter."
  }
}
variable "region" {
  type    = string
  default = "nyc3"
  validation {
    condition     = contains(["nyc1", "nyc2", "nyc3"], var.region)
    error_message = "Region must be nyc1, nyc2 or nyc3."
  }
}
variable "size" {
  type    = string
  default = "s-1vcpu-2gb"
  validation {
    condition     = try(length(var.size) <= 64 && can(regex("^[a-z0-9]+(-[a-z0-9]+)*$", var.size)), false)
    error_message = "Invalid size slug."
  }
}
variable "max_monthly_usd" {
  type    = number
  default = 20
  validation {
    condition     = try(var.max_monthly_usd >= 1 && var.max_monthly_usd <= 1000 && floor(var.max_monthly_usd) == var.max_monthly_usd, false)
    error_message = "Monthly budget must be an integer from 1 to 1000."
  }
}
variable "admin_cidrs" {
  type     = list(string)
  nullable = false
  validation {
    condition = length(var.admin_cidrs) >= 1 && length(var.admin_cidrs) <= 32 && length(distinct(var.admin_cidrs)) == length(var.admin_cidrs) && alltrue([
      for cidr in var.admin_cidrs : try(
        can(regex("^[0-9.]+/(2[4-9]|3[0-2])$", cidr)) &&
        "${cidrhost(cidr, 0)}/${split("/", cidr)[1]}" == cidr &&
        length(local.denied_prefixes.admin) > 0 &&
        alltrue([for blocked, bits in local.denied_prefixes.admin :
          length(distinct([for network in [cidr, blocked] :
            cidrhost("${split("/", network)[0]}/${min(tonumber(split("/", cidr)[1]), bits)}", 0)
          ])) == 2
      ]), false)
    ])
    error_message = "Supply 1 to 32 distinct canonical public IPv4 /24 to /32 CIDRs."
  }
}
variable "ssh_public_key" {
  sensitive = true
  type      = string
  nullable  = false
  validation {
    condition     = can(regex("^ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI[A-P][A-Za-z0-9+/]{42}$", var.ssh_public_key))
    error_message = "SSH key must be canonical OpenSSH Ed25519 public key text."
  }
}
variable "overlay_cidr" {
  type    = string
  default = "10.231.77.0/24"
  validation {
    condition = try(
      can(regex("^10\\.[0-9.]+/2[4-9]$", var.overlay_cidr)) &&
      "${cidrhost(var.overlay_cidr, 0)}/${split("/", var.overlay_cidr)[1]}" == var.overlay_cidr &&
      length(local.denied_prefixes.overlay) > 0 &&
      alltrue([for blocked, bits in local.denied_prefixes.overlay :
        length(distinct([for network in [var.overlay_cidr, blocked] :
          cidrhost("${split("/", network)[0]}/${min(tonumber(split("/", var.overlay_cidr)[1]), bits)}", 0)
        ])) == 2
    ]), false)
    error_message = "Overlay must be a canonical private IPv4 /24 to /29 outside reserved ranges."
  }
}
variable "alert_email" {
  type    = string
  default = ""
  validation {
    condition     = try(var.alert_email == "" || (length(var.alert_email) <= 254 && can(regex("^[A-Za-z0-9_+%-]+(\\.[A-Za-z0-9_+%-]+)*@[A-Za-z0-9]+(-[A-Za-z0-9]+)*(\\.[A-Za-z0-9]+(-[A-Za-z0-9]+)*)+$", var.alert_email))), false)
    error_message = "Invalid alert email."
  }
}

locals {
  denied = jsondecode(file("${path.module}/../../../internal/netpolicy/reserved.json"))
  denied_prefixes = {
    for group, cidrs in local.denied : group => {
      for cidr in cidrs : cidr => tonumber(split("/", cidr)[1])
    }
  }
}
