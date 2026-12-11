#!/usr/bin/env sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
# Starts the demonstration identity provider (deploy/compose/compose.demo-sso.yaml):
# Dex in front of the demonstration directory, which it starts first if
# needed (scripts/demo-ldap.sh). Restarts the control plane with single
# sign-on on, then prints what to enter in the console (secrets stay in
# their files: the output names them). Development only.
#
# Creates once, in deploy/compose/.secrets/demo-sso/ (git-ignored): the
# client secret and Dex's configuration. Delete that directory and the
# container to start over (for instance after changing BASTION_WEB_PORT or
# BASTION_DEMO_SSO_PORT, which the configuration holds).
#
#   scripts/demo-sso.sh          # create if needed, start, print
#   scripts/demo-sso.sh --print  # print only
set -eu

root="$(cd "$(dirname "$0")/.." && pwd)"
compose="$root/deploy/compose"
dir="$compose/.secrets/demo-sso"
ldap="$compose/.secrets/demo-ldap"
base="dc=demo,dc=bastionos,dc=local"
port="${BASTION_DEMO_SSO_PORT:-15556}"
web="${BASTION_WEB_PORT:-8081}"
issuer="http://dex.localhost:$port/dex"
public="${BASTION_PUBLIC_URL:-http://127.0.0.1:$web}"
# The control plane drops trailing slashes from its public URL; so does
# the callback registered here, or the two would not match.
while [ "${public%/}" != "$public" ]; do public="${public%/}"; done

rand() { od -An -N16 -tx1 /dev/urandom | tr -d ' \n'; }

if [ "${1:-}" != "--print" ]; then
  [ -s "$ldap/bind_password" ] && [ -s "$ldap/certs/ca.crt" ] || "$root/scripts/demo-ldap.sh" >/dev/null
  mkdir -p "$dir"
  [ -s "$dir/client_secret" ] || rand > "$dir/client_secret"
  if [ ! -s "$dir/config.yaml" ]; then
    # The redirect URI is registered under both loopback names.
    cat > "$dir/config.yaml" <<YAML
issuer: $issuer
storage:
  type: memory
web:
  http: 0.0.0.0:$port
oauth2:
  skipApprovalScreen: true
staticClients:
  - id: bastionos
    name: BastionOS
    secret: $(cat "$dir/client_secret")
    redirectURIs:
      - $public/api/v1/auth/sso/callback
      - http://localhost:$web/api/v1/auth/sso/callback
connectors:
  - type: ldap
    id: demo-ldap
    name: Annuaire de démonstration
    config:
      host: demo-ldap:636
      rootCA: /etc/dex/ldap-ca.crt
      bindDN: cn=bastionos,ou=services,$base
      bindPW: $(cat "$ldap/bind_password")
      usernamePrompt: Identifiant
      userSearch:
        baseDN: ou=people,$base
        filter: (objectClass=inetOrgPerson)
        username: uid
        idAttr: entryUUID
        emailAttr: mail
        nameAttr: cn
        preferredUsernameAttr: uid
      groupSearch:
        baseDN: ou=groups,$base
        filter: (objectClass=groupOfNames)
        userMatchers:
          - userAttr: DN
            groupAttr: member
        nameAttr: cn
YAML
    # Read by Dex's own user (development only, git-ignored).
    chmod 644 "$dir/config.yaml"
    echo "created the demo provider's configuration"
  fi
  # Single sign-on is an Enterprise feature: the control plane is recreated
  # with the Compose files the running stack was started with
  # (compose.enterprise.yaml, compose.enterprise-modules.yaml, compose.ha.yaml…),
  # or it would come back as the Community build.
  set -- -f "$compose/compose.yaml"
  running="$(docker compose -f "$compose/compose.yaml" ps -q controlplane 2>/dev/null || true)"
  if [ -n "$running" ]; then
    files="$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project.config_files"}}' "$running" 2>/dev/null || true)"
    old_ifs="$IFS"
    IFS=,
    for f in $files; do
      case "$(basename "$f")" in
        compose.yaml | compose.demo-ldap.yaml | compose.demo-sso.yaml) ;;
        *) if [ -f "$f" ]; then set -- "$@" -f "$f"; fi ;;
      esac
    done
    IFS="$old_ifs"
  fi
  docker compose "$@" -f "$compose/compose.demo-ldap.yaml" -f "$compose/compose.demo-sso.yaml" \
    up -d --wait demo-sso controlplane
  # The console's proxy resolves the control plane once, at start: it must
  # follow the recreated container.
  docker compose -f "$compose/compose.yaml" restart web >/dev/null
fi

cat <<INFO

Demo identity provider: Administration > Identity providers > New provider
  Name              Démo SSO
  Issuer            $issuer
  Client ID         bastionos
  Client secret     contents of $dir/client_secret
  Groups claim      groups
  Scopes and claims > Scopes            openid profile email groups
  Scopes and claims > Username claim    email
    (the e-mail keeps these accounts apart from the same people synchronized
    from the demo directory, whose usernames are their uid)
Redirect URI shown by the console: $public/api/v1/auth/sso/callback

Then sign out: the login page offers "se connecter avec Démo SSO".
People: alice.martin, bruno.leroy, chloe.dubois, david.moreau, emma.petit, felix.garnier
Their password: in $ldap/users_password
Groups sent by the provider: bastion-admins, ops-linux, dba, support

The browser must reach $issuer: Chrome, Edge and Firefox resolve
*.localhost to this computer by themselves.
INFO
