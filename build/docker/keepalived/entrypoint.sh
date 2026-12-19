#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
#
# Keepalived for the virtual IP of a highly available installation
# (ADR-0145). The control plane of this machine writes the configuration
# into the shared volume; this script waits for it, starts keepalived,
# reloads it (SIGHUP) when the file changes and stops it, letting the
# address go, when the file goes away (virtual IP cleared or this host
# removed from it).
set -eu
conf=${BASTION_HA_KEEPALIVED_CONF:-/etc/bastionos-ha/keepalived.conf}
pid=

stop() {
  if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
    kill -TERM "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
  pid=
}
trap 'stop; exit 0' TERM INT

sum() { sha256sum "$conf" 2>/dev/null | cut -d' ' -f1; }

while :; do
  if [ ! -s "$conf" ]; then
    [ -z "$pid" ] || { echo "bastionos-keepalived: configuration removed, letting the virtual IP go"; stop; }
    sleep 3 & wait $! || true
    continue
  fi
  if [ -z "$pid" ] || ! kill -0 "$pid" 2>/dev/null; then
    if ! keepalived --config-test --use-file "$conf"; then
      echo "bastionos-keepalived: invalid configuration, waiting for a new one" >&2
      last=$(sum)
      while [ "$(sum)" = "$last" ] && [ -s "$conf" ]; do sleep 3 & wait $! || true; done
      continue
    fi
    echo "bastionos-keepalived: starting"
    keepalived --dont-fork --log-console --no-syslog --use-file "$conf" --pid /run/keepalived/keepalived.pid \
      --vrrp_pid /run/keepalived/vrrp.pid --checkers_pid /run/keepalived/checkers.pid &
    pid=$!
    last=$(sum)
  fi
  sleep 3 & wait $! || true
  now=$(sum)
  if [ -n "$now" ] && [ "$now" != "$last" ]; then
    if keepalived --config-test --use-file "$conf"; then
      echo "bastionos-keepalived: configuration changed, reloading"
      kill -HUP "$pid" 2>/dev/null || true
    else
      echo "bastionos-keepalived: new configuration invalid, keeping the running one" >&2
    fi
    last=$now
  fi
done
