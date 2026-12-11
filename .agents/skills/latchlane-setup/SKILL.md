---
name: latchlane-setup
description: Guide a user through choosing a Latchlane tier, setting up a solo WireGuard hub, and enrolling personal devices.
---

# Latchlane setup

Read [interview](references/interview.md) and establish who owns the devices
and which external state directory to use before writing anything. Collect
all solo inputs and review route overlap before initialization. Pass explicit
flags and use the public JSON results. Keep state, rendered configs, QR
artifacts and credentials out of agent context, logs and screenshots.

When init returns `recorded_only`, relay its message and end setup.
For solo, follow [DigitalOcean](references/digitalocean.md) and have the
operator review and explicitly authorize the specific plan and cost before
any apply, replacement or destruction. The operator executes cloud commands.
Use the [quickstart](../../../docs/solo-quickstart.md) for transfer, deployment
and revocation, then [enroll the phone and verify Crew](references/phone-and-crew.md).
