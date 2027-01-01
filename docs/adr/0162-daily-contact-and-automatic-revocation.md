# ADR-0162: Daily contact with the Control Center and automatic revocation

- Status: Accepted (asked for by the product owner, 2026-12-23)
- Date: 2026-12-23
- Amends: [ADR-0133](0133-usage-report-to-the-control-center.md) (a report
  had no effect on the installation),
  [ADR-0098](0098-community-core-and-enterprise-build.md) (what closes the
  Enterprise functions)
- Related: [ADR-0013](0013-licensing.md); the Control Center's ADR-0014 (the
  answering side)

## Context

A license revoked in the Control Center kept working until its end: the
installation only learned of it from a trust registry signed offline and
imported by hand, by the very customer whose license was revoked. The
answer to the daily usage report did say `revoked`, but it was logged only,
and it was not signed: anyone who can redirect the name of the Control
Center could have forged it.

Some customers must run with no outbound connection at all. That has to be
agreed before the license is issued, not decided by whoever runs the
installation.

## Decision

### Two modes, signed in the license
A Basic, Standard or Ultimate license may sign `connection`:

| `connection` | Daily contact | A revocation applies | Without a contact |
|---|---|---|---|
| `connected` | required | at the next contact | Enterprise functions close after 14 days |
| `isolated` | none is ever made | by an imported trust registry | nothing closes |
| absent (issued before) | the usage report of ADR-0133 | by an imported trust registry | nothing closes |

An isolated license sends nothing, even with `BASTION_USAGE_REPORT=true`;
`bastionos usage export` still writes its report.

### A status signed ahead
The Control Center signs the status of each connected license ahead, stores
it and delivers it as the answer to the daily report: `signed_status`, a
document of format `bastionos-license-status` signed by its operational key
(its own signature domain), with the license, the installation, the status,
`issued_at` and `expires_at` (72 hours at most). Nothing in it comes from the
request: the server the installations reach needs no access to the key, and
the Control Center can be split in two later.

The control plane accepts it only when a key of the trust registry signed it,
inside the key's validity, for this license and this installation, before
`expires_at`, not dated more than a day in the future, and no older than the
last one accepted. Anything else is a failed contact, retried an hour later.
The grace runs from `issued_at`, never from the time of reception: a status
kept and presented again gains nothing, whoever presents it.

The root key stays offline, so the operational key signs. The report carries
the `registry_version` the installation holds, and the answer brings the
current trust registry when it is newer; it is verified against the
compiled-in root and never goes back. A rotated operational key therefore
reaches the installations without an import.

### What is kept
Table `license_contacts` (migration 0110), one row per license that had a
contact or an extension: the last signed status and the last grace
extension, exact bytes, verified again on every read. Consequences:

- a date changed in the database does not extend anything;
- removing a license and importing it again does not lift a revocation;
- before any contact, the 14 days run from the license's own signed start,
  not from its import: a restored backup or another import does not start
  them again. A license imported long after it was issued opens at its first
  contact, made right after the import;
- importing a license records the start of its replacement for each license
  it signs in `supersedes` (`replaced_at`, migration 0111), whatever their
  mode: from that date, importing one of them again is refused
  (`replaced`). A new license imported before it starts leaves the way back
  to the current one;
- with a license in place, a newer registry that comes with a refused
  license is kept: it revokes an isolated license also when the file
  imported is that very license. A registry can also be imported alone, in
  place of the license file;
- a cluster has one state: whichever node made the contact, all of them
  read it, and a database that fails over carries it.

### Effects
- `revoked`: the license is `invalid` with reason `revoked`, as when a
  registry lists it. No grace. Audited once.
- `superseded`: the status also signs `superseded_at`, the start of the
  license that replaces this one. The administrators are told at once to
  import the new one; 14 days after that date (`license.ReplacementGrace`)
  the state is `limited: replaced` and the Enterprise functions close as
  below. No contact nor extension moves this date, and a renewal under way
  has the whole period to be imported.
- 48 hours without a contact: a banner for the administrators gives the
  closing date.
- 14 days (`license.ContactGrace`) without a contact, counted from the last
  signed status, or from the start of the license before any: `limited:
  no_contact`. The Enterprise functions close exactly as after the end of a
  license (ADR-0098): read-only, single sign-on stopped. The next contact
  reopens them.
- Never touched: open sessions, data, audit, recordings, the core, local
  administrators.
- `BASTION_USAGE_REPORT=false`, or `BASTION_UPDATE_CHECK=false` when it is
  unset, is a missing contact like any other; the license page says that the
  configuration turns it off.

- The contact follows an import within a minute, wherever it was made: the
  console wakes the control plane that answers it, and every control plane
  looks each minute for a connected license the Control Center never
  answered about (`controlplane license import` runs in another process).

### Behind a proxy
A closed network often reaches the Internet through an HTTP proxy only.
`BASTION_OUTBOUND_PROXY` names it, with `BASTION_OUTBOUND_CA_FILE` for the
authority of a proxy that inspects TLS (Helm: `controlplane.outbound`). They
apply to the calls to the vendor only: this contact, the check for a newer
release (ADR-0107) and the download of the Enterprise archive. `HTTPS_PROXY`
is not passed to the control plane by Compose: it would also catch OpenBao
and the storage. The signature is what is trusted, so an inspecting proxy
can hide a revocation (as cutting the network does) but not forge a status.

### When the Control Center is down
The vendor signs a grace extension (`bastionos-grace-extension`, license,
installation, end date at most 90 days after its signature). It is imported
where a license is (console, `controlplane license import`) and moves the
closing date. It lifts neither a revocation nor the end of the license.

## Consequences

- A release older than this one refuses a license that signs `connection`
  (unknown fields are refused): the Control Center issues such licenses once
  this release is out, and refuses them for an installation that reported an
  older version.
- An isolated installation cannot be revoked from outside: only the end of
  its license, a registry its operator imports, or the import of a license
  that replaces it, closes it. The same goes for a license without a mode:
  the vendor issues it again as `connected`.
- Setting the host's clock back is caught by the latest time seen (ADR-0013)
  and by statuses dated in the future. Restoring the whole machine and its
  clock together, with the network cut, is not: nothing local can tell.
- A customer who controls the host can always modify the software. This
  makes a revocation effective for everyone who runs it as delivered; it is
  not an anti-piracy measure.
