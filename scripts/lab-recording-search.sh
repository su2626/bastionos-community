#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
# Lab of search in recordings (ADR-0122), on a Compose stack that is
# already up:
#
#   ./scripts/dev-secrets.sh
#   docker compose -f deploy/compose/compose.yaml up -d --build --wait
#   ./scripts/lab-recording-search.sh [user]
#
# Starts the test targets of scripts/ssh-e2e.sh, records an SSH shell
# (a corrected `rm -rf`, a table, a progress bar, a secret) and a
# PostgreSQL session through the gateways, checks that the search finds
# them with the moment of each replay, then gives `user` (default
# lab-auditor), an administrator of the organization, a password to try
# it in the console. The targets are removed at the end; the sessions,
# their recordings and their text stay in the stack.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
export BASTION_LAB_USER="${1:-lab-auditor}"
export BASTION_E2E_RUN=TestRecordingSearchLab
exec "$root/scripts/ssh-e2e.sh"
