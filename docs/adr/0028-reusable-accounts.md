# ADR-0028: Reusable accounts, one definition given to many assets, sharing a secret by default

- Status: Accepted (2026-11-18)
- Date: 2026-11-18
- Amends: [ADR-0005](0005-gateway-authorization.md) (which secret path a checkout may wrap)

## Context

Accounts belong to one asset (EP-INV-01). An operator with forty Linux
servers that all carry `nimda` (administration) and `app` (the
application) had to create eighty accounts and type eighty passwords. The
product owner asked to define an account once and give it to the servers
chosen, as other bastions do with account templates.

The question left open: when ten servers get `nimda`, do they share one
secret, or does each get its own copy?

## Decision

- **A template** (`account_templates`) holds the name, username,
  credential type, privileged flag, description and, optionally, a secret
  stored at its own OpenBao path `orgs/<org>/templates/<id>`.
- **Applying** a template to assets (by asset, or by node, sub-nodes
  included) creates on each asset an **ordinary account** that remembers
  its template (`accounts.template_id`). Access policies, connections,
  recordings and audit keep working on accounts, unchanged. An account of
  the same username made by hand is linked rather than duplicated, and
  keeps its own secret if it has one.
- **Secret: shared by default, own on demand.** An account made from a
  template follows the template's secret (`secret_from_template`): its
  `secret_ref` is the template's path and version, set in the same
  transaction as the template's, so one change of the `nimda` password
  reaches every server at once. Giving one account a secret of its own
  ends the sharing for that account only.
- **Checkout** wraps the template's path for a following account; the
  database refuses any other combination (`accounts_secret_ref_format`
  checks the path against the account's own ID, or its template's while
  it follows). Superseded template versions are destroyed under the locks
  of the template and of its followers, as for an account.
- A template is deleted only when no account was made from it; otherwise
  it is disabled and can no longer be applied.

## Why sharing by default

The shared secret mirrors the targets as they are: when `nimda` has the
same password on forty servers, forty copies in the vault add no
protection and forty chances to drift. Per-server secrets only help once
the bastion changes them on the servers (rotation, Secrets Autopilot,
P4); then each account gets its own secret, which this model already
supports. Until then, one secret is the honest picture and the easiest to
rotate by hand.

## Consequences

- A leak of a template's secret concerns every following account; the
  console shows how many accounts follow each template.
- Changing a template's username, retyping a following account, or
  retyping a template that has followers, is refused: the shared secret
  must stay usable on every asset.
- The gateway's check that a credential belongs to the account (ADR-0005)
  widens to the template's path, only when the authorization decision
  names that template ([ACCOUNT-SECRETS](../features/ACCOUNT-SECRETS.md) §5).
- Rotation (P3 manual, P4 automatic) will work per account and naturally
  turn followers into accounts with their own secret.
