#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
#
# The load balancer of "everything included" (ADR-0147), run by the
# haproxy service of compose.ha-bundled.yaml in the HAProxy image. The
# control plane writes BASTION_HA_HAPROXY_CONF when a virtual IP is set;
# this script starts HAProxy once the file is there, reloads it when the
# file changes (after a check), and stops it when the file goes away.
set -u

conf=${BASTION_HA_HAPROXY_CONF:?BASTION_HA_HAPROXY_CONF}
pid=
sum=

stop() {
  [ -z "$pid" ] && return
  kill "$pid" 2>/dev/null
  wait "$pid" 2>/dev/null
  pid=
  sum=
}
trap 'stop; exit 0' TERM INT

while :; do
  if [ ! -s "$conf" ]; then
    [ -z "$pid" ] || { echo "haproxy: no configuration, stopping"; stop; }
  else
    now=$(sha256sum "$conf" | cut -d' ' -f1)
    if [ -n "$pid" ] && ! kill -0 "$pid" 2>/dev/null; then
      echo "haproxy: stopped, starting again"
      pid=''
      sum=''
    fi
    if [ "$now" != "$sum" ]; then
      if haproxy -c -q -f "$conf"; then
        if [ -z "$pid" ]; then
          echo "haproxy: starting"
          haproxy -W -db -f "$conf" &
          pid=$!
        else
          echo "haproxy: configuration changed, reloading"
          kill -USR2 "$pid"
        fi
        sum=$now
      else
        echo "haproxy: the configuration does not pass the check, left as it was" >&2
        sum=$now
      fi
    fi
  fi
  sleep 2 &
  wait $!
done
