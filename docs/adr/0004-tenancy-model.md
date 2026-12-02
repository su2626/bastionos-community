# ADR-0004: Tenancy model: organizations with row-level isolation

- Status: Accepted (2026-11-17)
- Date: 2026-11-17

## Context
The charter requires "users and organizations" and "tenant isolation".
JumpServer offers organizations inside one installation. BastionOS is
self-hosted: each customer runs their own installation.

## Decision
- An **installation** belongs to one customer. Inside it, **organizations**
  are logical tenants (business units, subsidiaries, MSP customers).
- Every tenant-scoped table has `org_id UUID NOT NULL`; every query goes
  through a repository layer that requires an org scope.
- PostgreSQL **row-level security** policies on tenant tables use a
  per-transaction setting (`SET LOCAL bastionos.org_id`) as defence in depth.
- Users are global to the installation and are members of one or more
  organizations with per-organization roles. A system organization holds
  installation-wide administrators.
- OpenBao paths, NATS subjects, S3 prefixes and audit events all carry the
  organization identifier.
- A shared multi-customer SaaS is **out of scope**; if needed later it will
  use one installation per customer.

## Alternatives considered
- Schema per organization: heavy migrations, poor for many orgs.
- Database per organization: strongest isolation, high operational cost for
  self-hosted customers.
- No organizations: blocks MSP and large-enterprise use cases.

## Consequences
Cross-org leakage tests are mandatory for every API (see
[TEST-STRATEGY](../quality/TEST-STRATEGY.md)). RLS adds a small query cost.
