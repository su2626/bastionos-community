# ADR-0160: Rules by attribute, priorities, notices and clipboard policies

- Status: Accepted
- Date: 2026-12-21
- Builds on: [ADR-0137](0137-sign-in-rules.md),
  [ADR-0138](0138-connection-confirmation.md)

## Context

Next to other bastions, the rules of BastionOS 1.6.1 lacked a few forms:

- Sign-in rules: no filter on user attributes, networks only as CIDR (no
  `a-b` ranges), no action that lets the sign-in through but tells
  someone.
- Access policies: no "every user" or "every asset" in one click, no
  attribute filter, no accounts named by username, no priority.
- Masking policies: the replacement was always `******`; no attribute
  filter.
- Clipboard: no rule of its own. It followed the upload and download
  actions of the access, with fixed limits (256 KiB of text, 256 MB per
  file).
- Schedules were a list of windows, tedious to draw.

## Decision

1. **Attribute filters.** A rule may name its users, and its targets, by
   attributes: a list of at most 10 conditions `{attr, op, values}` that
   must all hold (`[]` is no filter).
   - User attributes: `username`, `display_name`, `email`, `group`.
   - Target attributes: `name`, `address`, `platform`, `tag`, `node` (the
     node and its parents), `account`.
   - Operators: `equals`, `not_equals`, `contains`, `starts_with`,
     `ends_with`, `regex`, `in_network` (address only). Comparisons ignore
     case, except `regex`. An attribute with several values (groups, tags,
     nodes) matches when one value does; `not_equals` when none does.
   - A filter, when set, replaces the named users (or targets) of the
     rule. For a deny, the user's disabled groups count too, as before.
   - In sign-in rules, which cover the whole installation, a condition on
     `group` also names its organizations (1 to 100): only their groups
     count (2026-12-24). A rule stored earlier with the name alone is bound
     once to the organizations that have such a group: what it decides does
     not change. When several, none, or a pattern fits, the rule is marked
     `to_confirm`, in the console and in the log at the start, until an
     administrator saves it. While no organization is known, a namesake
     can only narrow what the rule lets through. No migration: the stored
     condition gains two fields that earlier versions ignore; the rules
     are not to be edited while machines of both versions run.
2. **Address ranges** `a.b.c.d-e.f.g.h` next to the networks, in sign-in
   rules and access policies (same family, start not after end).
3. **Access policies** gain `all_users`, `all_assets`, `account_names`
   (accounts by username, case ignored) and `priority` (1 to 1000,
   default 50). Of the policies that apply, only those of the best (lowest)
   priority decide; within it, allows minus denies as before. Policies
   left at the default priority therefore decide together, as in 1.6.1.
   Seats count the members a broad allow covers.
4. **Sign-in action `notify`**: the sign-in goes through; a
   `sign_in_reviews` row in status `notified` lists the rule's reviewers
   as recipients, shown under the view `notices` of Sign-ins to confirm.
5. **Masking**: `mask_text` (1 to 32 printable characters, default
   `******`) is what `redact` shows; its first character fills the
   partial and e-mail masks. Masking policies take the same filters and
   account names.
6. **Clipboard policies** (`/orgs/{orgId}/clipboard-policies`, permissions
   `policies:read` / `policies:write`): for each operation (copy: desktop
   to user; paste: user to desktop), the first active policy that matches,
   by priority then name, and names the operation allows or refuses it,
   with limits (characters of text, megabytes per file; 0 is the
   installation's limit). With no such policy, copy follows download and
   paste follows upload, as before. A text over its limit is dropped
   whole, never cut. Enforced by the SSH gateway for native RDP
   (cliprdr, drive) and for desktops in the browser (guacd clipboard
   streams held until their end).
7. **Schedules** hold up to 84 windows and are drawn on a week grid of
   half hours in the console.

Migration 0108. Community.

## Consequences

- A priority lets a narrow allow beat a broad deny, which was impossible
  before: an administrator who gives a deny a worse priority than an
  allow sets it aside. The default keeps the old rule ("a matching deny
  with every action always wins") for anyone who does not use priorities.
- During a rolling upgrade, a control plane still on 1.6.2 ignores
  `all_users`, `all_assets`, filters, account names and priorities, and
  a gateway on 1.6.2 ignores clipboard policies. Use them once every node
  runs 1.6.3.
- Filters are evaluated in code; a rule with filters costs one read of
  the user's or the target's attributes, only when such a rule exists.
- Not done here: approving a sign-in through an Access Workflow circuit,
  and accounts chosen at connection time (virtual accounts).
