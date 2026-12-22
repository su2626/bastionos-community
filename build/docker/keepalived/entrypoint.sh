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

# /run is a fresh tmpfs (the root filesystem is read-only); recreate the
# directory this script and keepalived write their runtime state into.
mkdir -p /run/keepalived

stop() {
  if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
    kill -TERM "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
  pid=
}
trap 'stop; exit 0' TERM INT

sum() { sha256sum "$1" 2>/dev/null | cut -d' ' -f1; }

# The shared file is copied into this container's own storage first: the
# copy is the one checked, then loaded (and reloaded), so a file changed
# in the shared volume between the check and the load is never run
# (ADR-0151).
run=/run/keepalived/keepalived.conf
new=/run/keepalived/keepalived.conf.new

# The control plane writes the configuration (ADR-0145), and keepalived
# runs its scripts as root on the host's network: only the lines the
# control plane writes pass, with the two track scripts of the image
# (ADR-0151). Anything else (another script, notify, include, a
# variable) keeps the configuration out.
allowed='^((#.*)|()|(\})|(global_defs \{)|(router_id bastionos-[a-z0-9][a-z0-9.-]{0,62})|(script_user root)|(enable_script_security)|(vrrp_script bastionos_(haproxy|ready) \{)|(script "/usr/bin/curl -fsS -o /dev/null -m 2 http://127\.0\.0\.1:[0-9]{1,5}/healthz")|(script "/usr/local/bin/bastionos-ready")|((interval|timeout|fall|rise|weight|priority|advert_int|virtual_router_id) [0-9]{1,3})|(init_fail)|(vrrp_instance bastionos \{)|(state BACKUP)|(interface [A-Za-z0-9_.:-]{1,15})|(nopreempt)|(unicast_src_ip [0-9]{1,3}(\.[0-9]{1,3}){3})|(unicast_peer \{)|([0-9]{1,3}(\.[0-9]{1,3}){3})|(virtual_ipaddress \{)|([0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2} dev [A-Za-z0-9_.:-]{1,15})|(track_script \{)|(bastionos_(haproxy|ready)))$'
# take copies the shared file, checks the copy and, when it passes, makes
# it the one keepalived runs; last is then the copy's sum.
take() {
  rm -f "$new"
  (umask 077 && cp "$conf" "$new") 2>/dev/null || return 1
  last=$(sum "$new")
  bad=$(sed 's/^[[:space:]]*//; s/[[:space:]]*$//' "$new" | grep -vxE "$allowed" | head -1)
  if [ -n "$bad" ]; then
    echo "bastionos-keepalived: line refused in the configuration: $bad" >&2
    return 1
  fi
  keepalived --config-test --use-file "$new" || return 1
  mv -f "$new" "$run"
}

last=
while :; do
  if [ ! -s "$conf" ]; then
    [ -z "$pid" ] || { echo "bastionos-keepalived: configuration removed, letting the virtual IP go"; stop; }
    sleep 3 & wait $! || true
    continue
  fi
  if [ -z "$pid" ] || ! kill -0 "$pid" 2>/dev/null; then
    if ! take; then
      echo "bastionos-keepalived: invalid configuration, waiting for a new one" >&2
      while [ "$(sum "$conf")" = "$last" ] && [ -s "$conf" ]; do sleep 3 & wait $! || true; done
      continue
    fi
    echo "bastionos-keepalived: starting"
    # Clear any stale pid files before the launch: keepalived reads an empty
    # or stale pid file as a live daemon and exits with "daemon is already
    # running". No keepalived of ours runs when we reach here (the loop checks
    # $pid), so clearing them is safe.
    rm -f /run/keepalived/keepalived.pid /run/keepalived/vrrp.pid /run/keepalived/checkers.pid
    keepalived --dont-fork --log-console --no-syslog --use-file "$run" --pid /run/keepalived/keepalived.pid \
      --vrrp_pid /run/keepalived/vrrp.pid --checkers_pid /run/keepalived/checkers.pid &
    pid=$!
  fi
  sleep 3 & wait $! || true
  now=$(sum "$conf")
  if [ -n "$now" ] && [ "$now" != "$last" ]; then
    if take; then
      echo "bastionos-keepalived: configuration changed, reloading"
      kill -HUP "$pid" 2>/dev/null || true
    else
      echo "bastionos-keepalived: new configuration invalid, keeping the running one" >&2
    fi
  fi
done
