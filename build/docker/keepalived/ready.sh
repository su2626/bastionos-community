#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
#
# Keepalived's track script (ADR-0145): succeeds while this machine's
# control plane is ready, so that the virtual IP follows the active host.
# A standby control plane answers 503 "standby".
exec curl -fsS -o /dev/null -m 2 -k "${BASTION_HA_CHECK_URL:-http://127.0.0.1:8080/readyz}"
