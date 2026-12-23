# Access policies (EP-AUTHZ-02)

Status: implemented for policies, evaluation and simulation. Gateways call
the evaluator with EP-SSH-01; MFA freshness and client type conditions come
with EP-IAM-03 and the gateways; JIT requests and approvals are a later
item ([ADR-0012](../adr/0012-premium-boundary.md)).

Access policies decide who may open a session to which account
([ADR-0006](../adr/0006-authorization-model.md)). They are a different
model from administrative roles ([ADR-0020](../adr/0020-administrative-rbac.md)):
an `org_admin` has no session access unless a policy grants it.

## 1. Model

A policy is a typed record of one organization:

| Field | Meaning |
|---|---|
| `name`, `description` | Name unique per organization regardless of case. |
| `effect` | `allow` or `deny`. **Deny wins.** |
| `status` | `active` or `disabled`; a disabled policy does nothing. |
| `subjects` | Users (members of the organization) and groups; at least one, at most 100. |
| `targets` | Nodes (every asset below them, at any depth), assets (every account on them) and accounts; at least one, at most 100. |
| `protocols` | Protocols it applies to (`ssh`, `rdp`…); empty for all. |
| `source_cidrs` | Client networks it applies to (IPv4 or IPv6, normalized: `10.1.2.3/8` is stored as `10.0.0.0/8`, and an IPv4-mapped network `::ffff:10.0.0.0/104` as `10.0.0.0/8`); empty for any. An IPv4 client matches a network that contains its address in either notation (`a.b.c.d` or `::ffff:a.b.c.d`). |
| `valid_from`, `valid_until` | Validity window (until is exclusive): time-bound access. A week before `valid_until`, an active allow is announced once (ADR-0127): audit event `access.policy_ending`, and "My access" shows each member the date. |
| `time_zone`, `schedule` | Weekly windows (`days`, `start`, `end` as `HH:MM`, end up to `24:00`) in an IANA time zone (default `UTC`); empty for any time. A night shift is two windows. |
| `actions` | What an allow grants, or what a deny takes away ([ADR-0024](../adr/0024-policy-actions.md)): `connect` (shells and commands), `download` (reading files over SFTP), `export` (downloading tables from the SQL workbench, [ADR-0093](../adr/0093-workbench-exports.md)), `upload` (sending and changing files over SFTP). At least one. Written without any: `connect` for an allow, all four for a deny. |
| `confirmation` | On an allow only ([ADR-0138](../adr/0138-connection-confirmation.md)): `users`, `groups` (up to 50 each) and `minutes` (1 to 30, default 5). A reviewer, never the user, confirms each connection this allow grants before it opens; one approval opens one connection of the asking session within 10 minutes. The API answers `409 CONFIRMATION_REQUIRED` with `review_id`; the SSH gateway holds the client; *Connections to confirm* lists what waits. |

### Broad forms and priorities (ADR-0160)

| Field | Meaning |
|---|---|
| `priority` | 1 to 1000, default 50. Of the policies that apply, **only those of the best (lowest) priority decide**; within it, allows minus denies as above. Left at the default, every policy decides together, as before. |
| `all_users` | Every member of the organization, instead of subjects. |
| `user_filter` | Members chosen by attributes (`username`, `display_name`, `email`, `group`): up to 10 conditions `{attr, op, values}`, all must hold. Replaces the subjects. |
| `all_assets` | Every account of every asset, instead of targets. |
| `asset_filter` | Targets chosen by attributes (`name`, `address`, `platform`, `tag`, `node`, `account`), as above. Replaces the targets. |
| `account_names` | Up to 50 account usernames (case ignored): only those accounts of the targets. Empty: every account. |
| `source_ranges` | Address ranges `a.b.c.d-e.f.g.h` next to `source_cidrs`. |

Operators: `equals`, `not_equals`, `contains`, `starts_with`, `ends_with`,
`regex` (RE2, case kept), `in_network` (address only, CIDR or range); the
others ignore case. A deny's user filter also sees the user's disabled
groups. A priority lets a narrow allow beat a broad deny: give the deny a
worse (higher) number only on purpose.

During a rolling upgrade a control plane on 1.6.2 ignores these fields:
use them once every node runs 1.6.3.

Subjects and targets must belong to the organization (composite foreign
keys, and a check that answers `400` before the insert). A node named by a
policy cannot be deleted (`409 NODE_NOT_EMPTY`): deleting it would silently
weaken a deny. A user who leaves the organization leaves its policies.
Groups are never deleted, only disabled.

## 2. Evaluation

`access.Evaluate` is pure and deterministic. For a request (user, account,
protocol, source address, time):

1. **State**, before any policy: an organization, user, asset or account that
   is disabled denies (`organization_disabled`, `user_disabled`,
   `asset_disabled`, `account_disabled`), as does a user who is not a member
   (`not_member`) or a protocol the asset does not offer
   (`protocol_not_enabled`).
2. **Applicable policies**: active, naming the user (directly or through a
   group), and the account, its asset or one of the asset's nodes or their
   ancestors (all of them, however deep the tree), for this protocol, and
   whose conditions hold at that time, from that address.
3. **Decision**: the actions granted are those of the applicable allows
   minus those of the applicable denies. Some left: allowed (`allowed`,
   with the actions, citing the allows and the denies that took actions
   away). None left: denied, `denied_by_policy` citing the denies when one
   matched (a deny with every action always denies), otherwise
   `no_matching_policy`.

Rules that keep it fail-closed:

- A condition that cannot be evaluated counts as met for a deny and unmet
  for an allow: an unknown source address never satisfies an allow with
  networks and always satisfies a deny with networks; the same for a time
  zone that cannot be loaded (zone data is embedded in the binary).
- A disabled group carries its denies, never its allows: disabling a group
  never widens access.
- Conditions only narrow: adding one to an allow never grants more, adding
  one to a deny never takes access away. A property-based test
  (`TestEvaluateProperties`, 20,000 random cases) checks these rules over
  the granted actions, that a matching deny with every action always wins,
  that removing an allow or dropping one of its actions never grants, and
  that removing a deny never takes an action away.

## 3. API

| Operation | Permission |
|---|---|
| `GET /orgs/{orgId}/access-policies`, `GET …/{policyId}` | `policies:read` (`org_admin`, `org_auditor`) or `installation:organizations:read` |
| `POST /orgs/{orgId}/access-policies`, `PUT …/{policyId}`, `DELETE …/{policyId}` | `policies:write` (`org_admin`) or `installation:organizations:write` |
| `POST /orgs/{orgId}/access-simulation` | `policies:read` |

`PUT` replaces the whole policy, subjects and targets included (an absent
`status` keeps the current one). The simulation evaluates a hypothetical
connection exactly as a gateway will, without connecting, and returns the
decision, the reason and the deciding policies; it changes nothing and is
not audited.

## 4. Audit

`bastionos.audit.admin.change/v1`, resource `access_policy`, actions
`create`, `update`, `delete`, with the name, effect, status, actions and
the number of subjects and targets. Session decisions are audited by the
control plane when a gateway asks (`access.decision`, EP-SSH-01) with the
deciding policy IDs and the granted actions.

## 5. Later items

- MFA freshness and client type conditions; account username patterns.
- Effective access views ("who can reach this account", "what can this user
  reach"). The console screen for policies and simulation is described in
  [WEB-CONSOLE](WEB-CONSOLE.md) §5.
- Re-evaluating a typed model against Cedar if conditions outgrow it
  (ADR-0006).

## Access granted by a module (ADR-0075)

A premium module, such as Access Workflow once a request is approved, grants
access by creating a **module grant**: an allow policy for one user on one
account, for the actions asked, with a `valid_until` at most 31 days after
its start. It carries `managed_by` (the module) and `reference` (its
request), shows in the policy list as granted by an access request, and is
evaluated like any other policy. It cannot be changed (`409
POLICY_MANAGED`); deleting it revokes the access at once. A module creates
grants only while the license entitles it; deleting one never needs the
license. Ended grants are deleted a week after their end, with one audit
event per organization.
