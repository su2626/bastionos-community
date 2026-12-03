#!/usr/bin/env sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
# Starts the demonstration directory (deploy/compose/compose.demo-ldap.yaml)
# and prints what to enter in the console to synchronize it and to log in
# with its accounts. Development only.
#
# Creates once, in deploy/compose/.secrets/demo-ldap/ (git-ignored): a CA and
# the server certificate, random passwords, and the entries (people and
# groups). Delete that directory and the container to start over.
#
#   scripts/demo-ldap.sh          # create if needed, start, print
#   scripts/demo-ldap.sh --print  # print only
set -eu

root="$(cd "$(dirname "$0")/.." && pwd)"
compose="$root/deploy/compose"
dir="$compose/.secrets/demo-ldap"
base="dc=demo,dc=bastionos,dc=local"

rand() { od -An -N12 -tx1 /dev/urandom | tr -d ' \n'; }

if [ "${1:-}" != "--print" ]; then
  command -v openssl >/dev/null 2>&1 || { echo "openssl is required" >&2; exit 1; }
  mkdir -p "$dir/certs" "$dir/ldif"
  if [ ! -s "$dir/certs/ldap.crt" ]; then
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 825 \
      -subj "/CN=BastionOS demo directory CA" \
      -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
      -keyout "$dir/ca.key" -out "$dir/certs/ca.crt" 2>/dev/null
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=demo-ldap" \
      -keyout "$dir/certs/ldap.key" -out "$dir/ldap.csr" 2>/dev/null
    printf 'subjectAltName=DNS:demo-ldap,DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' > "$dir/ldap.ext"
    openssl x509 -req -in "$dir/ldap.csr" -CA "$dir/certs/ca.crt" -CAkey "$dir/ca.key" -CAcreateserial \
      -days 825 -extfile "$dir/ldap.ext" -out "$dir/certs/ldap.crt" 2>/dev/null
    rm -f "$dir/ldap.csr" "$dir/ldap.ext"
    # Read by the container's own user (development only, git-ignored).
    chmod 644 "$dir/certs/"*
    chmod 600 "$dir/ca.key"
    echo "created the demo directory's certificates"
  fi
  [ -s "$dir/admin_password" ] || { rand > "$dir/admin_password"; chmod 644 "$dir/admin_password"; }
  [ -s "$dir/bind_password" ] || rand > "$dir/bind_password"
  [ -s "$dir/users_password" ] || rand > "$dir/users_password"
  if [ ! -s "$dir/ldif/50-demo.ldif" ]; then
    bind="$(cat "$dir/bind_password")"
    pw="$(cat "$dir/users_password")"
    {
      printf 'dn: ou=people,%s\nobjectClass: organizationalUnit\nou: people\n\n' "$base"
      printf 'dn: ou=groups,%s\nobjectClass: organizationalUnit\nou: groups\n\n' "$base"
      printf 'dn: ou=services,%s\nobjectClass: organizationalUnit\nou: services\n\n' "$base"
      # The account BastionOS binds with: reads people and groups.
      printf 'dn: cn=bastionos,ou=services,%s\nobjectClass: organizationalRole\nobjectClass: simpleSecurityObject\ncn: bastionos\nuserPassword: %s\n\n' "$base" "$bind"
      for u in "alice.martin:Alice:Martin" "bruno.leroy:Bruno:Leroy" "chloe.dubois:Chloé:Dubois" \
        "david.moreau:David:Moreau" "emma.petit:Emma:Petit" "felix.garnier:Félix:Garnier"; do
        uid="${u%%:*}"; rest="${u#*:}"; given="${rest%%:*}"; sn="${rest#*:}"
        printf 'dn: uid=%s,ou=people,%s\nobjectClass: inetOrgPerson\nuid: %s\ncn: %s %s\ngivenName: %s\nsn: %s\nmail: %s@demo.bastionos.local\nuserPassword: %s\n\n' \
          "$uid" "$base" "$uid" "$given" "$sn" "$given" "$sn" "$uid" "$pw"
      done
      group() {
        name="$1"; shift
        printf 'dn: cn=%s,ou=groups,%s\nobjectClass: groupOfNames\ncn: %s\n' "$name" "$base" "$name"
        for m in "$@"; do printf 'member: uid=%s,ou=people,%s\n' "$m" "$base"; done
        printf '\n'
      }
      group bastion-admins alice.martin
      group ops-linux alice.martin bruno.leroy chloe.dubois
      group dba bruno.leroy david.moreau
      group support emma.petit felix.garnier chloe.dubois
    } > "$dir/ldif/50-demo.ldif"
    # The bind account may read the tree, after the image's rule that keeps
    # passwords from everyone but the administrator;
    # anonymous users may not.
    printf 'dn: olcDatabase={1}mdb,cn=config\nchangetype: modify\nadd: olcAccess\nolcAccess: {2}to * by dn.exact="cn=bastionos,ou=services,%s" read by * break\n' \
      "$base" > "$dir/ldif/40-acl.ldif"
    chmod 644 "$dir/ldif/"*
    echo "created the demo directory's entries"
  fi
  # BASTION_COMPOSE: the Compose command of an installation (bastionos CLI,
  # ADR-0095), whose .env already names the overlays.
  if [ -n "${BASTION_COMPOSE:-}" ]; then
    $BASTION_COMPOSE up -d --wait demo-ldap
  else
    docker compose -f "$compose/compose.yaml" -f "$compose/compose.demo-ldap.yaml" up -d --wait demo-ldap
  fi
fi

cat <<INFO

Demo directory: Administration > Directories > New directory
  Flavor            OpenLDAP
  URL               ldaps://demo-ldap:636
  CA certificate    contents of $dir/certs/ca.crt
  Bind DN           cn=bastionos,ou=services,$base
  Bind password     contents of $dir/bind_password
  User base DN      ou=people,$base
  Group base DN     ou=groups,$base
  (filters and attributes: leave empty, the OpenLDAP defaults apply)

People: alice.martin, bruno.leroy, chloe.dubois, david.moreau, emma.petit, felix.garnier
Their password: in $dir/users_password
Groups: bastion-admins, ops-linux, dba, support

From the host: ldaps://localhost:\${BASTION_DEMO_LDAP_PORT:-16636}
INFO
