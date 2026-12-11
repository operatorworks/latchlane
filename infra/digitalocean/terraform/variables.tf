variable "name" {
  type     = string
  nullable = false
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,39}[a-z0-9]$", var.name))
    error_message = "Specify a DNS label of 3 to 41 characters starting with a lowercase letter."
  }
}
variable "region" {
  type     = string
  default  = "nyc3"
  nullable = false
  validation {
    condition     = contains(["nyc1", "nyc2", "nyc3"], var.region)
    error_message = "Region must be nyc1, nyc2 or nyc3."
  }
}
variable "size" {
  type     = string
  default  = "s-1vcpu-2gb"
  nullable = false
  validation {
    condition     = length(var.size) <= 64 && can(regex("^[a-z0-9]+(-[a-z0-9]+)*$", var.size))
    error_message = "Invalid size slug."
  }
}
variable "max_monthly_usd" {
  type     = number
  default  = 20
  nullable = false
  validation {
    condition     = var.max_monthly_usd >= 1 && var.max_monthly_usd <= 1000 && floor(var.max_monthly_usd) == var.max_monthly_usd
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
      alltrue([for blocked in local.denied_bounds.admin : sum([for index, octet in split(".", cidrhost(cidr, -1)) : tonumber(octet) * pow(256, 3 - index)]) < blocked[0] || blocked[1] < sum([for index, octet in split(".", cidrhost(cidr, 0)) : tonumber(octet) * pow(256, 3 - index)])]), false)
    ])
    error_message = "Supply 1 to 32 distinct canonical public IPv4 /24 to /32 CIDRs."
  }
}
variable "ssh_public_key" {
  type     = string
  nullable = false
  validation {
    condition     = can(regex("^ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI[A-P][A-Za-z0-9+/]{42}$", var.ssh_public_key))
    error_message = "SSH key must be canonical OpenSSH Ed25519 public key text."
  }
}
variable "overlay_cidr" {
  type     = string
  default  = "10.231.77.0/24"
  nullable = false
  validation {
    condition = try(
      can(regex("^10\\.[0-9.]+/2[4-9]$", var.overlay_cidr)) &&
      "${cidrhost(var.overlay_cidr, 0)}/${split("/", var.overlay_cidr)[1]}" == var.overlay_cidr &&
    alltrue([for blocked in local.denied_bounds.overlay : sum([for index, octet in split(".", cidrhost(var.overlay_cidr, -1)) : tonumber(octet) * pow(256, 3 - index)]) < blocked[0] || blocked[1] < sum([for index, octet in split(".", cidrhost(var.overlay_cidr, 0)) : tonumber(octet) * pow(256, 3 - index)])]), false)
    error_message = "Overlay must be a canonical private IPv4 /24 to /29 outside reserved ranges."
  }
}
variable "alert_email" {
  type     = string
  default  = ""
  nullable = false
  validation {
    condition     = var.alert_email == "" || (length(var.alert_email) <= 254 && can(regex("^[A-Za-z0-9_+%-]+(\\.[A-Za-z0-9_+%-]+)*@[A-Za-z0-9]+(-[A-Za-z0-9]+)*(\\.[A-Za-z0-9]+(-[A-Za-z0-9]+)*)+$", var.alert_email)))
    error_message = "Invalid alert email."
  }
}

locals {
  denied = jsondecode(file("${path.module}/../../../internal/netpolicy/reserved.json"))
  denied_bounds = {
    for group, cidrs in local.denied : group => [
      for cidr in cidrs : [
        for offset in [0, -1] : sum([
          for index, octet in split(".", cidrhost(cidr, offset)) : tonumber(octet) * pow(256, 3 - index)
        ])
      ]
    ]
  }
}
