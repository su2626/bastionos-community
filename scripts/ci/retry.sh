#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
# retry.sh <command...>: runs a command that reaches the network again
# after a failure, with a growing wait (10 s, 30 s, 60 s, 120 s), for a
# CI runner whose connection drops at times (a VPN switch on the runner
# host, a mirror that closes the connection). The command's own failure
# comes back after the last attempt. CI_RETRY_WAITS changes the waits.
set -uo pipefail
[ $# -gt 0 ] || { echo "usage: retry.sh <command...>" >&2; exit 2; }
waits=${CI_RETRY_WAITS:-"10 30 60 120"}
attempt=1
for wait in $waits ""; do
  "$@" && exit 0
  status=$?
  [ -n "$wait" ] || break
  echo "::warning::attempt $attempt of '$*' failed (exit $status), again in ${wait}s"
  sleep "$wait"
  attempt=$((attempt + 1))
done
echo "::error::'$*' failed $attempt times" >&2
exit "$status"
