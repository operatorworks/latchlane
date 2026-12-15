---
name: latchlane-setup
description: Guide owner-controlled WireGuard hubs and phone or Linux peer enrollment.
---

# Latchlane setup

Read [interview](references/interview.md). Establish ownership, external encrypted
state and route overlap before writing. Pass explicit flags and consume public
JSON. Keep credentials, private identifiers, state, configs and QR artifacts out
of prompts/logs/screenshots. Future tiers return `recorded_only`; relay its exact
message and end setup.

For solo, follow [DigitalOcean](references/digitalocean.md). Present the exact
source/input/plan/cost for operator review and Matt's approval before any cloud
or host action. The operator executes these commands. Existing mode is lookup-only,
with zero managed resources; a separate owner preflight/install follows. Keep
owner recovery credentials distinct from restricted routine admin. Use separate
state per engine/target and stop on destroy/replace or target mismatch. Retain
the strict CLI validation record binding original bytes to effective defaults;
use it for planning, inspection, preflight and request preparation as described
in the DigitalOcean reference.

Route Spark and Steam Deck to [Linux peers](references/linux-peers.md), using file
transfer instead of QR/Crew. Deck import happens before hub admission and must
verify autoconnect off. Route phones separately to
[phone and Crew](references/phone-and-crew.md); QR produces a new protected .png
under state. Follow the [quickstart](../../../docs/solo-quickstart.md) for fixed
wrapper operations and revocation. No real-host acceptance is implied by mocks.
