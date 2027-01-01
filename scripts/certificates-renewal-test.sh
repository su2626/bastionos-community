#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
# The certificates scripts/dev-secrets.sh makes are renewed before they end:
# an installation of 1.6.4 or earlier made them for one year, and stopped
# after it. Renewed, the certificates and the authority accept the previous
# ones and are accepted by them, so that running services and the other
# hosts of a cluster never disagree. Needs openssl only. DEV_SECRETS names
# another script to try.
set -euo pipefail
cd "$(dirname "$0")/.."
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
mkdir -p "$t/scripts"
cp "${DEV_SECRETS:-scripts/dev-secrets.sh}" "$t/scripts/dev-secrets.sh"
s=$t/deploy/compose/.secrets tls=$t/deploy/compose/.secrets/internal-tls
run() { "$t/scripts/dev-secrets.sh" >"$t/out" 2>&1 || { cat "$t/out" >&2; fail "dev-secrets.sh"; }; }
lasts() { openssl x509 -in "$2" -noout -checkend $(($1 * 86400)) >/dev/null; }
key_of() { openssl x509 -in "$1" -noout -pubkey; }
sum() { (cd "$s" && find . -type f -print0 | sort -z | xargs -0 sha256sum); }

run
for f in "$tls"/*.pem "$s/db-listener-tls/cert.pem" "$s/relay-web-tls/cert.pem"; do
  lasts 3600 "$f" || fail "$f is made for less than ten years"
done
openssl verify -CAfile "$tls/ca.pem" "$tls/controlplane.pem" >/dev/null || fail "a new certificate is not signed by the authority"
sum >"$t/before"; run; sum >"$t/after"
cmp -s "$t/before" "$t/after" || fail "a second run changed files"

# As an earlier version made them: one year.
year() { # NAME: the certificate of the internal authority, for a year
  openssl req -new -key "$tls/$1.key" -subj "/CN=$1" -out "$t/csr" 2>/dev/null
  openssl x509 -in "$tls/$1.pem" -noout -ext subjectAltName | tail -n +2 | sed 's/^ */subjectAltName=/' >"$t/ext"
  openssl x509 -req -in "$t/csr" -CA "$tls/ca.pem" -CAkey "$tls/ca.key" -CAcreateserial -days 365 -extfile "$t/ext" -out "$t/new" 2>/dev/null
  cat "$t/new" >"$tls/$1.pem"
}
openssl req -x509 -key "$tls/ca.key" -days 365 -subj "/CN=BastionOS development internal CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -out "$t/ca" 2>/dev/null
cat "$t/ca" >"$tls/ca.pem"
for f in "$tls"/*.key; do n=$(basename "$f" .key); [ "$n" = ca ] || year "$n"; done
# The operator's own certificate for the database clients, soon over.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 5 -subj "/CN=db.example.com" \
  -keyout "$s/db-listener-tls/key.pem" -out "$s/db-listener-tls/cert.pem" 2>/dev/null
cp -r "$s" "$t/old"
inode=$(stat -c %i "$tls/controlplane.pem" "$tls/ca.pem")

# A joined host has no key of the authority: nothing changes there.
mv "$tls/ca.key" "$t/ca.key"
sum >"$t/before"; run; sum >"$t/after"
cmp -s "$t/before" "$t/after" || fail "a host without the authority's key changed files"
mv "$t/ca.key" "$tls/ca.key"

run
old=$t/old/internal-tls
for f in "$tls"/*.pem; do
  n=$(basename "$f")
  lasts 3600 "$f" || fail "$n was not renewed"
  [ "$(key_of "$f")" = "$(key_of "$old/$n")" ] || fail "$n was renewed with another key"
  [ "$n" != ca.pem ] || continue
  openssl verify -CAfile "$tls/ca.pem" "$old/$n" >/dev/null || fail "the renewed authority refuses the previous $n"
  openssl verify -CAfile "$old/ca.pem" "$f" >/dev/null || fail "the previous authority refuses the renewed $n"
done
[ "$inode" = "$(stat -c %i "$tls/controlplane.pem" "$tls/ca.pem")" ] || fail "a file was replaced: a running container keeps the previous one"
openssl x509 -in "$tls/ssh-gateway.pem" -noout -ext subjectAltName | grep -q spiffe://bastionos/gateway/ssh || fail "the identity changed"
[ "$(stat -c %a "$tls/ca.key")" = 600 ] || fail "ca.key is readable"
cmp -s "$s/db-listener-tls/cert.pem" "$t/old/db-listener-tls/cert.pem" || fail "the operator's certificate was replaced"

# The database gateway's certificate names the bastion (kubectl checks it).
db=$s/db-listener-tls/cert.pem env=$t/deploy/compose/.env
names() { openssl x509 -in "$db" -noout "$1" "$2" | grep -q "does match"; }
rm -r "$s/db-listener-tls"; run # as 1.6.5 made it: localhost only
names -checkhost localhost || fail "localhost is not in the certificate"
cp "$db" "$t/old-db.pem"; inode=$(stat -c %i "$db")
mv "$tls/ca.key" "$t/ca.key" # the same on a joined host
printf 'BASTION_PUBLIC_URL=https://console.example.com:8443\nBASTION_DB_PUBLIC_HOST=bastion.example.com\n' >"$env"
run
mv "$t/ca.key" "$tls/ca.key"
names -checkhost bastion.example.com || fail "the certificate of 1.6.5 did not get the bastion's name"
names -checkhost localhost && names -checkhost db-gateway || fail "the previous names are gone"
[ "$(key_of "$db")" = "$(key_of "$t/old-db.pem")" ] || fail "made again with another key"
[ "$inode" = "$(stat -c %i "$db")" ] || fail "the file was replaced"
sum >"$t/before"; run; sum >"$t/after"
cmp -s "$t/before" "$t/after" || fail "made again without a reason"
printf 'BASTION_PUBLIC_URL=https://console.example.com:8443\n' >"$env"; run
names -checkhost console.example.com || fail "the console's name is not used"
for ip in 192.0.2.7 2001:db8::7; do
  echo "BASTION_DB_PUBLIC_HOST=$ip" >"$env"; run
  names -checkip "$ip" || fail "$ip is not an address of the certificate"
done
echo 'BASTION_PUBLIC_URL=https://[2001:db8::8]:8443' >"$env"; run
names -checkip 2001:db8::8 || fail "the address of the console's URL is not used"
# The operator's own is never touched, whatever its names.
openssl req -x509 -key "$s/db-listener-tls/key.pem" -days 3650 -subj "/CN=mine.example.com" -out "$db" 2>/dev/null
cp "$db" "$t/mine"; run
cmp -s "$db" "$t/mine" || fail "the operator's certificate was replaced"
echo "OK: certificates renewed with their keys, previous ones still accepted"
