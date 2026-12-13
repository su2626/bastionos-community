#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
# Entry point of the SSH certificate lab's targets (ADR-0120,
# compose.ssh-cert-lab.yaml): installs the distribution's own OpenSSH
# server, with the accounts root and deploy and no password nor key, then
# runs sshd in the foreground. The server trusts nothing until the setup
# script of BastionOS runs on it. Test only.
set -eu
if command -v apt-get >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq >/dev/null
  apt-get install -y -qq --no-install-recommends openssh-server procps >/dev/null
elif command -v dnf >/dev/null 2>&1; then
  dnf install -y -q openssh-server procps-ng shadow-utils >/dev/null
elif command -v microdnf >/dev/null 2>&1; then
  microdnf install -y openssh-server procps-ng shadow-utils >/dev/null
elif command -v apk >/dev/null 2>&1; then
  apk add -q --no-cache openssh-server openssh-keygen
fi
mkdir -p /run/sshd
ssh-keygen -A >/dev/null
id deploy >/dev/null 2>&1 || useradd -m -s /bin/sh deploy 2>/dev/null || adduser -D -s /bin/sh deploy
# No password, but not locked: sshd refuses a locked account even by key.
for u in root deploy; do
  sed -i "s/^$u:[^:]*:/$u:*:/" /etc/shadow
done
touch /run/bastionos-lab-ready
exec /usr/sbin/sshd -D -e
