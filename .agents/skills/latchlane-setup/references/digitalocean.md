# DigitalOcean handoff

Run `infra prepare` for the recorded backend and check its public output.
Use the external archive and protected backend instructions in the
[DigitalOcean README](../../../../infra/digitalocean/README.md). For the
operator's review, present the target account, backend, resource changes,
replacements, cost and network exposure. Wait for explicit authorization
of that exact plan. A change requires fresh authorization.

After the operator deploys, compare the exported `overlay_hub_address` to
the CLI's `hub_overlay_address`. Have the operator verify console recovery,
SSH host identity, cloud-init, passwordless sudo, actual VPC routes and
nftables before transferring configs. Use the public `hub_endpoint` for
peer renders. Reconcile partial deployments with the original engine.
