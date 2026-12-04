# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
# Passphrase of the backups' secrets (ADR-0055), sourced by
# compose-backup.sh and compose-restore.sh.
#
# The secrets of a backup (deploy/compose/.secrets: OpenBao's unseal key,
# the MFA seed key, passwords) are encrypted with a passphrase, with GnuPG
# (AES-256, key derived by iterated and salted SHA-512, integrity checked
# on decryption). The passphrase is never in the backup: whoever creates
# the installation stores it in a vault (a password manager, a safe, the
# OpenBao of another installation). Without it, a backup cannot be
# restored.
#
# It is read from the file BASTION_BACKUP_PASSPHRASE_FILE (first line), for
# scheduled backups; otherwise asked on the terminal. Never on a command
# line nor in the environment, where other processes can read it.

backup_min_passphrase=12

backup_gnupg=""

backup_gpg_setup() {
  command -v gpg >/dev/null 2>&1 || fail "gpg (GnuPG) is required to encrypt the backup's secrets: install it (apt install gnupg)"
  # A keyring of its own, removed at exit: nothing is cached in the user's.
  backup_gnupg=$(mktemp -d)
}

# Removes the keyring backup_gpg_setup created, and nothing else: never
# the operator's own GNUPGHOME.
backup_gpg_cleanup() {
  if [ -n "$backup_gnupg" ] && [ -d "$backup_gnupg" ]; then
    GNUPGHOME=$backup_gnupg gpgconf --kill gpg-agent >/dev/null 2>&1 || true
    rm -rf "$backup_gnupg"
  fi
  backup_gnupg=""
}

# backup_passphrase confirm: sets backup_pass, from the file or the
# terminal (asked twice when confirm is "confirm").
backup_passphrase() {
  local f=${BASTION_BACKUP_PASSPHRASE_FILE:-} again
  if [ -n "$f" ]; then
    [ -r "$f" ] || fail "BASTION_BACKUP_PASSPHRASE_FILE: $f cannot be read"
    if [ -n "$(find "$f" -perm /077 2>/dev/null)" ]; then
      log "warning: $f can be read by other users (chmod 600 it)"
    fi
    IFS= read -r backup_pass <"$f" || [ -n "${backup_pass:-}" ] || fail "BASTION_BACKUP_PASSPHRASE_FILE: $f is empty"
  elif [ -t 0 ]; then
    IFS= read -rsp "Passphrase of the backup's secrets: " backup_pass </dev/tty; echo >&2
    if [ "$1" = confirm ]; then
      IFS= read -rsp "Same passphrase again: " again </dev/tty; echo >&2
      [ "$backup_pass" = "$again" ] || fail "the two passphrases differ"
    fi
  else
    fail "no passphrase for the backup's secrets: set BASTION_BACKUP_PASSPHRASE_FILE to a file holding it, or run in a terminal"
  fi
  [ "${#backup_pass}" -ge "$backup_min_passphrase" ] || [ "$1" != confirm ] ||
    fail "the passphrase must have at least $backup_min_passphrase characters"
}

# backup_encrypt out: encrypts stdin into out.
backup_encrypt() {
  gpg --homedir "$backup_gnupg" --batch --quiet --yes --no-symkey-cache --pinentry-mode loopback --passphrase-fd 3 \
    --symmetric --cipher-algo AES256 --s2k-mode 3 --s2k-digest-algo SHA512 --s2k-count 65011712 \
    --force-mdc -o "$1" 3<<<"$backup_pass"
}

# backup_decrypt in: decrypts in to stdout; fails on a wrong passphrase or
# an altered file. gpg's exit status is not enough: it also "decrypts" a
# file that was never encrypted (a bare literal packet, gpg --store),
# which anybody can write. Its status lines, on a descriptor of their own,
# must say that one message was decrypted with the passphrase and that
# its integrity check passed; anything else is refused. What was written
# to stdout before a refusal must not be used: fail ends the script.
backup_decrypt() {
  local status rc=0
  status=$(mktemp "$backup_gnupg/status.XXXXXX")
  gpg --homedir "$backup_gnupg" --batch --quiet --no-symkey-cache --pinentry-mode loopback --passphrase-fd 3 \
    --status-fd 4 --decrypt "$1" 3<<<"$backup_pass" 4>"$status" 2>/dev/null || rc=$?
  if [ "$rc" -ne 0 ] ||
    ! grep -q '^\[GNUPG:\] NEED_PASSPHRASE_SYM ' "$status" ||
    ! grep -q '^\[GNUPG:\] DECRYPTION_OKAY$' "$status" ||
    ! grep -q '^\[GNUPG:\] GOODMDC$' "$status" ||
    grep -qE '^\[GNUPG:\] (BADMDC|DECRYPTION_FAILED|NODATA|ERROR|FAILURE|ENC_TO|NEED_PASSPHRASE)( |$)' "$status" ||
    [ "$(grep -c '^\[GNUPG:\] BEGIN_DECRYPTION$' "$status")" != 1 ] ||
    [ "$(grep -c '^\[GNUPG:\] PLAINTEXT ' "$status")" != 1 ]; then
    rm -f "$status"
    fail "$1 cannot be decrypted: wrong passphrase, or the file was altered or is not encrypted with the passphrase"
  fi
  rm -f "$status"
}
