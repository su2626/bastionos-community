#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
# The host's side of the NTP settings (ADR-0156, deploy/install/bastionos):
# what is read from the control plane is checked again, chrony's
# configuration is managed between markers and given back whole, the
# timesyncd drop-in, and the status parsing. No Docker, no root needed:
# compose, systemctl, chronyc and timedatectl are stubs.
set -euo pipefail
cd "$(dirname "$0")/.."
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

h="$t/home"; mkdir -p "$h/deploy/compose" "$t/bin"
cp deploy/install/bastionos "$h/bastionos"
printf 'BASTION_VERSION=1.6.3\nBASTION_NODE=bastion-a\n' >"$h/deploy/compose/.env"
printf '#!/bin/sh\nexit 0\n' >"$t/bin/systemctl"; chmod +x "$t/bin/systemctl"
cat >"$t/bin/chronyc" <<'STUB'
#!/bin/sh
echo '0A000001,10.0.0.1,3,1766327000.1,-0.000412,0.0001,0.0002,1.2,0.01,0.02,0.001,0.002,64.0,Normal'
STUB
cat >"$t/bin/timedatectl" <<'STUB'
#!/bin/sh
case "$*" in
  *NTPSynchronized*) echo yes ;;
  *ServerName*) echo ntp1.corp.example ;;
  timesync-status) printf '       Server: 10.0.0.1\n       Offset: -830us\n' ;;
esac
STUB
chmod +x "$t/bin/chronyc" "$t/bin/timedatectl"

run() {  # shell code run with the command's functions loaded
  PATH="$t/bin:$PATH" HOME="$t" LANG=C BASTION_HOME="$h" T="$t" bash -c '
    src=$(sed "s/^main \"\$@\"; exit \$?$//" "$BASTION_HOME/bastionos")
    eval "$src"
    compose() { cat "$T/desired"; }
    ntp_chrony_conf() { printf "%s" "$T/chrony.conf"; }
    NTP_DROPIN=$T/timesyncd.d/bastionos.conf
    '"$1"
}

# ntp_units: root of a user namespace, which cannot write the host's
# units, is no error. Skipped where they could really be written.
if [ ! -w /etc/systemd/system ]; then
  run 'id() { echo 0; }; ha_witness_here() { return 1; }; ntp_units' || fail "ntp_units as a namespace's root"
fi

# ntp_desired: good answers, and everything else refused.
printf 'mode servers\nsource 10.0.0.1\nsource ntp2.corp.example\n' >"$t/desired"
got=$(run 'ntp_desired && printf "%s|%s" "$NTP_MODE" "$NTP_SOURCES"')
[ "$got" = $'servers|10.0.0.1\nntp2.corp.example' ] || fail "desired: $got"
printf 'mode host\n' >"$t/desired"
run 'ntp_desired && [ "$NTP_MODE" = host ] && [ -z "$NTP_SOURCES" ]' || fail "host mode"
for bad in 'mode servers\nsource 10.0.0.1 iburst\n' 'mode servers\nsource $(id)\n' 'mode servers\n' 'mode host\nsource 10.0.0.1\n' \
  'mode ntp\nsource 10.0.0.1\n' 'mode servers\nsource 10.0.0.1\nconfdir /tmp\n' 'mode pools\nsource -x\n' \
  "mode servers\n$(for i in $(seq 11); do printf 'source s%s.example\\n' "$i"; done)"; do
  printf "$bad" >"$t/desired"
  if run 'ntp_desired'; then fail "accepted: $bad"; fi
done

# chrony: the conf's own sources are set aside, ours added, and mode host
# gives the original back byte for byte.
cat >"$t/chrony.conf" <<'CONF'
# Welcome to the chrony configuration file.
confdir /etc/chrony/conf.d
pool 2.debian.pool.ntp.org iburst
sourcedir /run/chrony-dhcp
sourcedir /etc/chrony/sources.d
  server 192.0.2.9 iburst
keyfile /etc/chrony/chrony.keys
driftfile /var/lib/chrony/chrony.drift
makestep 1 3
CONF
cp "$t/chrony.conf" "$t/orig.conf"
run 'ntp_chrony_apply servers $'"'"'10.0.0.1\n10.0.0.2\n'"'" || fail "chrony apply"
grep -q '^server 10.0.0.1 iburst$' "$t/chrony.conf" && grep -q '^server 10.0.0.2 iburst$' "$t/chrony.conf" || fail "sources missing: $(cat "$t/chrony.conf")"
[ "$(grep -cE '^[[:space:]]*(pool|server|sourcedir) ' "$t/chrony.conf")" = 2 ] || fail "own sources still active: $(cat "$t/chrony.conf")"
grep -q '^#bastionos-off# pool 2.debian.pool.ntp.org iburst$' "$t/chrony.conf" || fail "pool not set aside"
run 'ntp_chrony_apply pools $'"'"'0.pool.ntp.org\n'"'" || fail "chrony pools"
[ "$(grep -c '^# BEGIN bastionos' "$t/chrony.conf")" = 1 ] && grep -q '^pool 0.pool.ntp.org iburst$' "$t/chrony.conf" &&
  ! grep -q '^server 10.0.0.1' "$t/chrony.conf" || fail "pools: $(cat "$t/chrony.conf")"
run 'ntp_chrony_apply host ""' || fail "chrony host"
cmp -s "$t/chrony.conf" "$t/orig.conf" || fail "original not given back: $(diff "$t/orig.conf" "$t/chrony.conf")"

# ntp_sync: a change whose daemon did not restart is not taken for the
# setting applied before it, once that one is chosen again.
sync() {  # RESTART: ntp_sync with the daemon's restart as given
  run 'id() { echo 0; }; need_installed() { :; }; ntp_report() { :; }; ntp_daemon() { echo chrony; }
    NTP_STATE=$T/state; ntp_restart() { '"$1"'; }; ntp_sync --quiet' 2>/dev/null
}
printf 'mode servers\nsource 10.0.0.1\n' >"$t/desired"
sync true || fail "sync servers"
printf 'mode host\n' >"$t/desired"
if sync false; then fail "a failed restart is not told"; fi
printf 'mode servers\nsource 10.0.0.1\n' >"$t/desired"
sync true || fail "sync servers again"
grep -q '^server 10.0.0.1 iburst$' "$t/chrony.conf" || fail "servers chosen again, not applied: $(cat "$t/chrony.conf")"
run 'ntp_chrony_apply host ""' || fail "chrony host again"

# timesyncd: a drop-in, removed in mode host.
run 'ntp_timesyncd_apply servers $'"'"'10.0.0.1\nntp2.corp.example\n'"'" || fail "timesyncd apply"
grep -qx 'NTP=10.0.0.1 ntp2.corp.example' "$t/timesyncd.d/bastionos.conf" && grep -qx 'FallbackNTP=' "$t/timesyncd.d/bastionos.conf" ||
  fail "drop-in: $(cat "$t/timesyncd.d/bastionos.conf")"
run 'ntp_timesyncd_apply host ""' || fail "timesyncd host"
[ ! -e "$t/timesyncd.d/bastionos.conf" ] || fail "drop-in left"

# Status.
got=$(run 'ntp_status chrony; echo "$NTP_SYNC|$NTP_SOURCE|$NTP_OFFSET"')
[ "$got" = "true|10.0.0.1|-0.412" ] || fail "chrony status: $got"
got=$(run 'ntp_status timesyncd; echo "$NTP_SYNC|$NTP_SOURCE|$NTP_OFFSET"')
[ "$got" = "true|ntp1.corp.example|-0.830" ] || fail "timesyncd status: $got"
got=$(run 'ntp_node')
[ "$got" = bastion-a ] || fail "node: $got"
echo "ntp-host-test: ok"
