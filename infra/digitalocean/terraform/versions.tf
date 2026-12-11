terraform {
  required_version = "= 1.17.3"
  backend "local" {}
  required_providers {
    digitalocean = {
      source  = "digitalocean/digitalocean"
      version = "= 2.109.0"
    }
  }
}
