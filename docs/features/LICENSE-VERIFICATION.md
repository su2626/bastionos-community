# License verification (EP-LIC-01)

Status: verifier library and offline inspection command (EP-LIC-01);
license import, entitlements and seat counting (EP-LIC-02, §6).

Decision record: [ADR-0013](../adr/0013-licensing.md). Format, signer and
test vectors: `bastionos-control-center/docs/LICENSE-FORMAT.md`.

## 1. What it does

`libs/go/license` verifies, offline and without a server:

1. a **trust registry**, signed by an offline root key, which lists the
   operational signing keys, revoked keys and revoked licenses, with a
   monotonic version (a registry older than one already accepted is
   refused);
2. a **license**, signed by an operational key of that registry, whose
   payload gives the edition, the premium modules, the privileged seats and
   the validity window.

The result is a status: `not_yet_valid`, `active`, `grace` (until
`not_after + grace_days`) or `expired`. A status or an error only drives
premium entitlements. **None may disable a core feature**: access, sessions,
MFA, audit, command records, transfers, log export and break-glass access
keep working with no license, an invalid one or an expired one.

The library has no dependency outside the Go standard library, so that the
premium modules and the control center can consume it.

## 2. Rules

- Ed25519 (RFC 8032) over the exact payload bytes after a domain string
  (`bastionos-license/v1\n` or `bastionos-trust-registry/v1\n`): a registry
  signature never verifies as a license. JSON is never re-serialized.
- Strict decoding: unknown fields (an `alg` header, any field the format
  does not define),
  trailing data, another format or version, and documents over 64 KiB are
  refused.
- The license must be issued inside its key's validity window, by a key that
  is not revoked, and must not be revoked itself.
- The payload is checked as the signer checks it (editions, known modules,
  seat packs, seat total, dates, grace of at most 90 days).
- Editions ([ADR-0098](../adr/0098-community-core-and-enterprise-build.md)):
  `community`, `basic`, `standard`, `ultimate`; the legacy `pro`,
  `business` and `enterprise` are still read as Basic, Standard and
  Ultimate. `max_assets` (signed) is the edition's cap by default: 50 for
  Basic, 500 for Standard, 0 (unlimited) for Ultimate; a Basic, Standard or
  Ultimate license may sign another, 0 (unlimited) to 1 000 000
  ([ADR-0159](../adr/0159-asset-cap-chosen-at-issuance.md)). Community and
  the legacy editions sign 0; the legacy ones take the cap of the edition
  they read as (`pro` 50, `business` 500). The assets and privileged users counted are those of
  every organization, the system organization included. A Basic, Standard or Ultimate license must carry
  `instance_binding`. The Enterprise features an edition opens are a table
  compiled into the library (`license.Features`), not a list in the
  license.

## 3. Root keys

The root public keys are compiled into the release (`rootKeys` in
`libs/go/license/anchor.go`), never read from configuration, so that an
operator cannot be tricked into trusting another issuer.

Since 1.1.0 the list holds `root-2026`, the root of the key ceremony of
2026-11-27, whose private half stays offline. Releases before (1.0.0) know
no root: no registry verifies there, and every installation runs the
Community edition, which is the whole core. Adding or replacing a root is a
release change.

### Development root

Development images, built with the Go tag `devlicense`, trust one more
root, `dev-root`, whose keys anyone can derive (ADR-0081). There,

```sh
BASTION_GO_TAGS=devlicense docker compose build controlplane
docker compose run --rm --no-deps controlplane license dev > dev-license.json
```

prints a registry and an Enterprise license with every module, valid for a
year (`--installation ID` binds it), as the body of `PUT /system/license`.
`--edition basic|standard|ultimate --installation ID` signs that edition
instead, with its asset cap (50, 500, unlimited), bound to the
installation as the Control Center would; without `--edition` it is the
legacy edition `enterprise`, which opens what Ultimate opens.
Under Settings, License, the whole file goes in the license field, the
only one: the console sends the license and the registry it holds. Release images refuse it, and their
`license dev` signs nothing.

## 4. Offline inspection

```
controlplane license inspect --registry registry.json [--root BASE64URL] \
  [--min-version N] [--at 2027-01-01T00:00:00Z] license.json
```

It prints the registry version, the signing key, the status and what the
license grants, as JSON, and exits 0. An invalid document exits 1 with the
reason; a usage error exits 2. Without `--root` it uses the compiled-in
roots. It needs no database, no OpenBao and no configuration, so it runs on
an air-gapped host before a license is imported.

## 6. Import, entitlements and seats (EP-LIC-02)

The control plane keeps one license for the installation (table
`installation_license`, package `internal/licensing`):

- **Import** (`PUT /api/v1/system/license`, `installation:license:write`,
  console page `/admin/license`): the license file and, when one comes with
  it, a trust registry file; otherwise the stored registry is used. Refused
  with `422 LICENSE_REFUSED` and a `reason` when the documents do not
  verify, the license has expired (grace included), it is bound to another
  installation (`instance_binding` differs from the installation ID), or
  the registry is older than one already accepted. The registry version
  only grows, also in the database (a trigger). A trust registry alone is
  imported the same way, in place of the license: the stored license stays,
  or is revoked if the registry lists it (an isolated license has no other
  way, ADR-0162). Imports and removals are
  audited in the system organization.
- **Import from a shell** (`controlplane license import [FILE]`, standard
  input by default): the same JSON body, for an operator who has a shell
  on the control plane and no console session, such as an air-gapped
  installation or a test cluster (`scripts/ha-kind.sh` with `HA_LICENSE`).
  Same verification, same refusals (exit 1, `refused: <reason>`), same
  audit event; `imported_by` stays empty since no user is behind it. It
  prints what `license show` prints.
- **State** (`GET`, `installation:license:read`): the documents are
  verified again at every read, so the status follows time
  (`not_yet_valid`, `active`, `grace`, `expired`) and a stored license that
  no longer verifies is `invalid` with its reason. The installation then
  runs Community.
- **Seats**: a seat is an enabled user that an active allow policy of an
  active organization names, directly or through an active group, with an
  action, and that has not passed its `valid_until`. A user counts once
  across organizations. Denies are not subtracted, so the count does not
  depend on schedules or networks evaluated at connection time. Each
  organization is read in its own scope (row-level security). Seats are
  counted and shown; the new editions carry no seat limit (a user limit is
  not decided).
- **Assets** (product owner decision, 2026-11-24): every asset of every
  organization counts, active or disabled. Above the license's
  `max_assets`, the start is recorded (`asset_overage_since`); 7 days later
  creating an asset (`403 ASSET_LIMIT_REACHED`) and a module's import of a
  new asset are refused. During those 7 days, additions stop at a ceiling,
  the cap and a fifth more, at least 5 more (Basic 60, Standard 600,
  `assets.ceiling`; [ADR-0106](../adr/0106-asset-grace-ceiling.md)). Connections, sessions, audit, MFA, existing assets
  and their changes keep working, and premium modules are not limited for
  it. Removing and importing a license again keeps the start; going back
  under the cap ends it. Without a license there is no cap.
- **Clock**: the latest time seen is kept (`clock_seen_at`). A clock more
  than a day behind it is `clock_behind`: the license counts as expired
  (`limited: clock_rollback`, Community features) until the clock catches
  up. A license issued more than a day after the clock's now is refused
  (`issued_in_future`).
- **Tier and features**: `tier` is the edition among the four, Community
  unless the license is valid and nothing limits it; `features` lists the
  Enterprise features it opens. A closed feature refuses its changes with
  `403 EDITION_REQUIRED` (`feature`, `edition`), single sign-on stops while
  local and directory sign-in go on, and reads, sessions, audit and data
  are never touched (ADR-0098 §2). The console warns administrators 30
  days before the end, during the grace period and after it.
- **Overage** (product owner decision, 2026-11-17): when the seats used
  exceed the license's, the start is recorded; premium modules are limited
  7 days later, until the count is back within the license. Importing a
  license again, or removing it and importing it again, keeps the start:
  only a license with enough seats, or fewer users, ends the overage. A
  Community license has no seats to exceed.
- **Entitlements**: `State.Entitled(module)` is true when the module is in
  the license and nothing limits premium modules (`no_license`, `invalid`,
  `not_yet_valid`, `expired`, `seat_overage`, `clock_rollback`, `no_contact`, `replaced`). Only premium modules consult
  it; the core never does.
- **Removal** (`DELETE`): the installation runs Community; the registry and
  its version stay.
- **Daily contact** ([ADR-0162](../adr/0162-daily-contact-and-automatic-revocation.md)):
  a license that signs `connection: connected` needs a signed answer of the
  Control Center once a day (outbound HTTPS, port 443, through the proxy of
  the environment if any). A revocation in it applies at once (`invalid`,
  `revoked`). `contact.closes_at` is 14 days after the date of the last
  signed status, or after the start of the license before any; past it the
  state is `limited: no_contact` until the next contact. `connection: isolated` makes no contact and never closes for it:
  export the report with `bastionos usage export`. A license without the field
  is unchanged. A failure and its cause are on the background tasks page
  (`usage_report`); it is retried every hour, and right after an import.
- **Replaced license**: when the signed status says that a newer license
  replaces the stored one, `contact.replaced_at` is its start and the
  Enterprise functions close 14 days after it (`limited: replaced`) unless
  the new one is imported. A license that one imported here replaces is
  refused (`replaced`).
- **Grace extension**: a signed file the vendor gives when the Control
  Center cannot be reached, imported like a license. It moves `closes_at`
  (`contact.extended_until`), at most 90 days after its signature.

Not yet: usage snapshots signed by an instance key (ADR-0013), and the
entitlement endpoint the premium services will call.

## 7. Tests

- `libs/go/license`: the control center's vectors (`testdata/vectors.json`,
  copied unchanged) are accepted and refused as they say, and rebuilding
  them from the same inputs gives the same bytes, so both sides serialize
  the payload alike. Tampering, a rogue key relabelled with a trusted kid,
  cross-document replay, revocations, key windows, rollback, strict
  decoding, payload rules and the compiled-in root are covered.
- `services/controlplane/internal/service`: the `license inspect` command
  (exit codes, output, `--at`, `--min-version`, missing files), and the
  license endpoints (permissions, refusals with their reason, import,
  removal, audit events).
- `services/controlplane/internal/licensing`, against PostgreSQL: every
  refusal reason, status over time, registry rollback (also refused by the
  database), a release that does not trust the stored root, seat counting
  (groups, disabled groups, users, organizations, denies, ended and
  disabled policies, a user in two organizations) and the 7-day overage.
- `web/src/pages/License.test.tsx`: status, import with a refusal reason,
  removal after confirmation, read-only for auditors.

When the control center changes its vectors, copy the file again: the
format version must change with it.
