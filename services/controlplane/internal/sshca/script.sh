#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
# BastionOS: trust the SSH certificate authority of the organization
# @ORG@ (ADR-0120). The gateway then signs in on this server with a key
# and a certificate made for each connection, valid five minutes: there is
# no key or password of the account to store or to rotate.
#
# Run as root: curl -fsSL <bastion>/api/v1/ssh-ca/@ORG@/setup.sh | sudo sh
# It can run again, and changes nothing the second time. It adds the
# authority's public key to the file sshd's TrustedUserCAKeys names
# (/etc/ssh/bastionos_ca.pub when none is set), checks the configuration
# with sshd -t, puts the previous one back if it fails, and reloads sshd.
# BASTIONOS_SSHD_CONFIG names another sshd_config than /etc/ssh/sshd_config.
set -eu

key='@KEY@'
ca=/etc/ssh/bastionos_ca.pub
config=${BASTIONOS_SSHD_CONFIG:-/etc/ssh/sshd_config}

say() { printf 'bastionos: %s\n' "$*"; }
die() { printf 'bastionos: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run this as root (sudo sh)"
sshd=$(command -v sshd 2>/dev/null || true)
for c in /usr/sbin/sshd /usr/local/sbin/sshd /sbin/sshd; do
  if [ -z "$sshd" ] && [ -x "$c" ]; then sshd=$c; fi
done
[ -n "$sshd" ] || die "the OpenSSH server (sshd) is not installed"
[ -f "$config" ] || die "$config not found (set BASTIONOS_SSHD_CONFIG)"

# What sshd uses now; -T needs the host keys, which a running server has.
effective() { "$sshd" -T -f "$config" 2>/dev/null | awk -v k="$1" 'tolower($1) == k { $1 = ""; sub(/^ /, ""); print; exit }'; }
"$sshd" -t -f "$config" || die "the current sshd configuration is invalid: fix it first"
current=$(effective trustedusercakeys)
case $current in
  ""|none) file=$ca ;;
  *) file=$current ;;
esac

# The key, once: compared without its comment.
blob=$(printf '%s\n' "$key" | awk '{ print $1 " " $2 }')
umask 022
mkdir -p "$(dirname "$file")"
[ -f "$file" ] || : > "$file"
if awk -v b="$blob" '$1 " " $2 == b { found = 1 } END { exit !found }' "$file"; then
  say "the authority is already in $file"
else
  printf '%s\n' "$key" >> "$file"
  say "authority added to $file"
fi
chmod 0644 "$file"

if [ "$file" = "$ca" ] && [ "$current" != "$ca" ]; then
  # sshd keeps the first value it reads: the line goes in a drop-in read
  # first, or at the top of sshd_config, never after a Match block.
  backup="$config.bastionos.bak"
  cp -p "$config" "$backup"
  dir=$(dirname "$config")/sshd_config.d
  dropin=$dir/00-bastionos.conf
  if [ -d "$dir" ] && grep -Eiq '^[[:space:]]*Include[[:space:]].*sshd_config\.d' "$config"; then
    printf '# BastionOS SSH certificates (ADR-0120)\nTrustedUserCAKeys %s\n' "$ca" > "$dropin"
    chmod 0644 "$dropin"
    changed=$dropin
  else
    tmp="$config.bastionos.tmp"
    { printf '# BastionOS SSH certificates (ADR-0120)\nTrustedUserCAKeys %s\n\n' "$ca"; cat "$backup"; } > "$tmp"
    cat "$tmp" > "$config"
    rm -f "$tmp"
    changed=$config
  fi
  if ! "$sshd" -t -f "$config"; then
    cat "$backup" > "$config"
    [ "$changed" = "$config" ] || rm -f "$changed"
    die "sshd refused the new configuration: the previous one is back"
  fi
  say "sshd trusts $ca ($changed)"
fi

[ "$(effective trustedusercakeys)" = "$file" ] || die "sshd does not use $file: TrustedUserCAKeys is set elsewhere"
case $(effective pubkeyauthentication) in
  no) say "warning: PubkeyAuthentication is no: certificates are refused" ;;
esac
case $(effective authorizedprincipalsfile) in
  ""|none) ;;
  *) say "warning: AuthorizedPrincipalsFile is set: list each account's user name in it, or its certificates are refused" ;;
esac

# Reload: systemd (ssh on Debian and Ubuntu, sshd elsewhere), OpenRC,
# SysV, then the daemon itself. A socket-activated sshd reads the file at
# each connection.
reloaded=
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
  for u in ssh sshd; do
    if systemctl is-active --quiet "$u" 2>/dev/null && systemctl reload "$u" 2>/dev/null; then reloaded=$u; break; fi
  done
  [ -n "$reloaded" ] || ! systemctl is-active --quiet ssh.socket 2>/dev/null || reloaded=ssh.socket
fi
if [ -z "$reloaded" ] && command -v rc-service >/dev/null 2>&1 && rc-service sshd reload >/dev/null 2>&1; then reloaded=sshd; fi
if [ -z "$reloaded" ] && command -v service >/dev/null 2>&1; then
  for u in ssh sshd; do
    if service "$u" reload >/dev/null 2>&1; then reloaded=$u; break; fi
  done
fi
if [ -z "$reloaded" ]; then
  for p in /run/sshd.pid /var/run/sshd.pid /run/sshd/sshd.pid; do
    if [ -s "$p" ] && kill -HUP "$(cat "$p")" 2>/dev/null; then reloaded=$p; break; fi
  done
fi
if [ -n "$reloaded" ]; then say "sshd reloaded ($reloaded)"; else say "reload sshd yourself, or it reads the change at its next start"; fi
if command -v ssh-keygen >/dev/null 2>&1; then
  say "authority: $(printf '%s\n' "$key" | ssh-keygen -l -f - 2>/dev/null || printf '%s' "$blob")"
fi
say "done: in BastionOS, give this server's accounts the credential type certificate"
