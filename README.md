# Latchlane

Latchlane manages a personal IPv4 WireGuard network with a DigitalOcean hub.
The CLI generates keys and profiles locally. Terraform and Pulumi Go deploy
the same hub. Both omit a VPC ID, so DigitalOcean uses the account's regional
default VPC. Before choosing the immutable overlay, identify that default VPC
for the selected region and check its routes for overlap. Recheck it before
approving or deploying any new or replacement Droplet; for an existing hub,
check its actual attached VPC routes.
Existing-droplet mode performs only an ID lookup and leaves cloud resources
owner-managed. Its deployment overlay is explicitly `10.77.0.0/24`; the repository
default remains `10.231.77.0/24`. Linux peers use protected file enrollment.
Family, team and company selections are recorded for future use.

Build with Go 1.27.3.

```sh
go build ./cmd/latchlane
./latchlane --help
```

- [Solo quickstart](docs/solo-quickstart.md)
- [Connect your phone to Crew](docs/solo-quickstart.md#connect-your-phone-to-crew)
- [DigitalOcean deployment and offline verification](infra/digitalocean/README.md)
- [Existing-droplet hub](docs/existing-droplet-hub.md)
- [Linux peers](docs/linux-peers.md)
- [Guided setup skill](.agents/skills/latchlane-setup/SKILL.md)

Install GNU `sha256sum` on `PATH` (with `-c --status` support) for the
rendered firewall lifecycle checks. Run `go vet ./...`, `go test -race ./...`
and `golangci-lint run ./...` from the root. Install golangci-lint v2.16.0 from its versioned release. The
DigitalOcean README lists the mock and cross-engine parity gates.
