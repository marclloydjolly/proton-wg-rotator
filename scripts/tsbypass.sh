#!/usr/bin/env bash
# Keep Tailscale's own (underlay) traffic OFF the ProtonVPN tunnel.
#
# This gateway's `main` table default route is `dev wg0` (Proton), and Tailscale
# installs a rule (prio ~5210) sending its fwmark-0x80000 packets to `main` —
# i.e. through Proton. That pins Tailscale to the Proton exit and makes it flap
# on every exit rotation. We add a HIGHER-priority rule that sends those marked
# packets to a dedicated table whose default is the real LAN gateway, so
# Tailscale egresses directly. Normal (unmarked) client traffic is untouched and
# still goes out Proton.
#
# Idempotent: safe to run repeatedly and at every boot. Independent of wg0, so it
# survives Proton teardown/rebuild on swaps; a reboot is re-covered by the
# systemd oneshot that runs this.
set -euo pipefail

LAN_GW="${TSBYPASS_GW:-192.168.2.254}"
LAN_DEV="${TSBYPASS_DEV:-enp3s0f0}"
TABLE="${TSBYPASS_TABLE:-1011}"
PRIO="${TSBYPASS_PRIO:-1000}"
MARK="${TSBYPASS_MARK:-0x80000/0xff0000}"

# Dedicated table: default out the real LAN gateway.
ip route replace default via "$LAN_GW" dev "$LAN_DEV" table "$TABLE"

# High-priority rule for Tailscale's fwmark -> that table. Add only if absent.
if ! ip rule show | grep -q "lookup $TABLE"; then
  ip rule add priority "$PRIO" fwmark "$MARK" lookup "$TABLE"
fi

echo "tsbypass: fwmark $MARK -> table $TABLE (default via $LAN_GW dev $LAN_DEV), prio $PRIO"
