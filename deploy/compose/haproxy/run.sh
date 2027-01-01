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

# The control plane writes the configuration (ADR-0147), and HAProxy runs
# as root on the host's network: only the lines the control plane writes
# pass (ADR-0151). Anything else (a program, an external check, Lua, an
# environment variable) keeps the configuration out.
allowed='^((#.*)|()|(global)|(defaults)|(log stdout format raw local0 notice)|(log global)|(maxconn [0-9]{1,6})|(mode (tcp|http))|(option (tcplog|dontlognull))|(timeout (connect|client|server) [0-9]{1,5}[smh])|(balance (source|roundrobin))|(hash-type consistent)|(default-server inter 2s fall 2 rise 2 send-proxy-v2 check-send-proxy)|(default-server no-send-proxy-v2 no-check-send-proxy)|(timeout tunnel [0-9]{1,5}[smh])|(option forwardfor)|(option httpchk GET /api/v1/system/health)|(http-check expect status 200)|(frontend fe_[a-z0-9_]{1,32})|(backend be_[a-z0-9_]{1,32})|(no log)|(bind 127\.0\.0\.1:[0-9]{1,5})|(monitor-uri /healthz)|(bind [0-9]{1,3}(\.[0-9]{1,3}){3}:[0-9]{1,5} transparent)|(tcp-request inspect-delay 5s)|(tcp-request content accept if \{ req\.ssl_hello_type 1 \})|(use_backend be_[a-z0-9_]{1,32} if \{ req\.ssl_alpn bastionos-connector/1 \})|(default_backend be_[a-z0-9_]{1,32})|(server [a-z0-9][a-z0-9.-]{0,62} [0-9]{1,3}(\.[0-9]{1,3}){3}:[0-9]{1,5} check port [0-9]{1,5}))$'
# The shared file is copied into this container's own storage first: the
# copy is the one checked, then loaded (and reloaded), so a file changed
# in the shared volume between the check and the load is never run.
run=/run/haproxy.cfg
new=/run/haproxy.cfg.new
# take copies the shared file, checks the copy and, when it passes, makes
# it the one HAProxy runs; now is then the copy's sum.
take() {
  rm -f "$new"
  cp "$conf" "$new" 2>/dev/null || return 1
  now=$(sha256sum "$new" | cut -d' ' -f1)
  bad=$(sed 's/^[[:space:]]*//; s/[[:space:]]*$//' "$new" | grep -vxE "$allowed" | head -1)
  if [ -n "$bad" ]; then
    echo "haproxy: line refused in the configuration: $bad" >&2
    return 1
  fi
  haproxy -c -q -f "$new" || return 1
  mv -f "$new" "$run"
}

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
      if take; then
        if [ -z "$pid" ]; then
          echo "haproxy: starting"
          haproxy -W -db -f "$run" &
          pid=$!
        else
          echo "haproxy: configuration changed, reloading"
          kill -USR2 "$pid"
        fi
        sum=$now
      else
        echo "haproxy: the configuration does not pass the checks, left as it was" >&2
        sum=$now
      fi
    fi
  fi
  sleep 2 &
  wait $!
done
