# Linux file enrollment

Follow [Linux peers](../../../../docs/linux-peers.md). Generate all keys on the
admin machine, record allocated addresses from peer list, protect source configs
0600 and destination staging 0700, use scp -p and remove transfer copies only
after successful installation. Keep canonical state/rendered profiles protected.
Hub updates use the [quickstart’s conditional install → enable → start → status
block](../../../../docs/solo-quickstart.md). Use sync only for
rollout_pending/replaced_durability_uncertain recovery. For
`intended_revision_unconfirmed`, follow the quickstart's reviewed current-candidate
reinstall flow; never start/sync the old membership or use raw routine sudo.
Confirm current CLI revision and delete stale staged candidates. One rollout
at a time; never roll back revoked membership.

Spark: separately obtain Matt's wireguard-tools install approval, then the exact
profile/service-change approval. Revalidate platform/tools/route/wg0 ownership,
review listeners and peer exposure, install root-owned profile 0600 in 0700
WireGuard directory, enable wg-quick@wg0. Follow the canonical collision inventory
prerequisites and pending approved recovery for failed start/enable/confirmation.
Do not change existing forwarding.

Deck: access/authority/version checks remain pending until verified. Use local
Desktop Mode and `nmcli connection import type wireguard file "$DECK_PROFILE"`,
then prove the exact import receipt UUID matches the sole protected inventory
addition before modifying that UUID to `connection.autoconnect no`, down it
if activated, and verify no before manual activation. Import may autoactivate;
withhold hub admission during import. Add Spark and install its membership,
then add Deck/render only its file; defer the next hub render until verification.
On import/inventory failure or ambiguity, preserve all connections and withhold
hub admission. Follow the [canonical Deck recovery](../../../../docs/linux-peers.md#steam-deck):
separate recovery approval and exactly one current-attempt UUID proven by the
protected import receipt and inventories are required before acting. No pacman,
steamos-readonly change, global-network disable or Deck wg-quick service.

Live acceptance needs actual handshakes/counters, overlay ping/routes, unchanged
DNS/default/LAN/CGNAT routes, MTU probes, latency, two bounded Spark calls, revoked
peer denial after restart, and the real Deck outside home. Record protected
status/timing evidence; mocks/namespaces do not replace device acceptance.

Use the quickstart’s conditional transfer/install/start block for every rollout;
a rejected step must abort before enable/start. Deck staging names require a
`.conf` suffix and a valid unused interface stem of at most 15 bytes.
