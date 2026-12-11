# ADR-0101: Security alerts by SMS (Enterprise Standard)

- Status: Accepted (2026-11-25)
- Date: 2026-11-25
- Builds on: [ADR-0098](0098-community-core-and-enterprise-build.md)
  (editions, extension points, Enterprise build),
  [ADR-0050](0050-audit-export.md) (audit export: cursors, leases,
  secrets in OpenBao), [ADR-0046](0046-panic-mode-implementation.md) (panic mode)

## Context

The product owner set SMS alerts in Enterprise Standard (2026-11-24) and
asked for them on 2026-11-25. An on-call administrator must learn within a
minute that the installation was frozen, that a command policy raised an
alert or that sign-ins are failing in bulk, without watching the console
or a SIEM. Nothing in BastionOS sends a message to a person today: the
audit export (ADR-0050) feeds machines.

SMS costs money per message and a phone is a personal device, so the
feature must never flood a phone, never carry a secret, and never depend
on one provider. Several customers are Swiss or European and want a local
SMS gateway; others already pay for Twilio.

## Decision

### 1. What it is, in which edition

- An installation-level setting, managed by the installation's
  administrators: one SMS provider, up to 20 recipients, the triggers each
  recipient receives, and limits.
- Feature `sms-alerts`, opened by **Enterprise Standard** and above
  (`license.Features`). The contract marks its changes
  `x-bastionos-edition-feature: sms-alerts`; reads stay open, and
  disabling (`status: disabled`) is always allowed (ADR-0098 §2).
- New permissions `installation:alerts:read` and
  `installation:alerts:write`, given by `org_admin` in the system
  organization (both) and `org_auditor` (read).
- **No SMS one-time password as a second factor.** MFA is never gated by
  an edition (engineering rules), and SMS codes are a weak factor (SIM swap,
  SS7 interception, NIST SP 800-63B "restricted"): TOTP and passkeys stay
  the factors. RADIUS (planned, Basic) covers appliances that send SMS
  codes themselves.

### 2. The triggers come from the audit chain

The alerts read the audit events after a cursor, as the audit export does
(ADR-0050): every alert has a recorded event behind it, an outage of the
control plane delays alerts but loses none, and no new hook is added to
the code that acts. The triggers are a fixed list in the contract:

| Trigger | Events |
|---|---|
| `panic` | `panic.frozen`, `panic.lifted`, `panic.openbao_unseal` |
| `command_alert` | `session.command` whose policy action is `alert` |
| `command_denied` | `session.command` whose policy action is `deny` |
| `session_terminated` | `session.terminated` (a session cut by someone) |
| `login_failures` | `auth.login.failed`, when at least *threshold* (default 10, 3 to 1000) are recorded in 10 minutes in the installation |
| `audit_export_failing` | `admin.audit_export.failing` |

Only events recorded after the alerts were first switched on are read:
enabling the feature never sends the past. Events older than one hour
when they are read (a long outage of the provider or of the control
plane) are recorded as `expired`, not sent: a stale alert misleads.

### 3. What a message says, and what it never says

One line, at most 320 characters (two SMS segments), plain GSM 7-bit
characters where possible: a prefix (the installation's label, default
`BastionOS`), what happened, who, on what, the organization, the UTC time.
For example: `BastionOS prod: command alert "Destructive" by alice on
db-prod-1 (acme) 14:02 UTC`. **Never** the text
of a command, a statement, a password, a token or a reason typed by a user:
a command can hold a secret and an SMS lands on a phone outside the
bastion. The policy's name, the user's name, the asset's name and the
organization's slug are shown. The messages are in the language chosen in
the settings (`fr`, `en`, `de`, `it`).

### 4. Limits: a phone is never flooded

- **Cooldown** per recipient and trigger (default 5 minutes, 0 to 24 h):
  within it, further events are recorded as `suppressed`, and the next
  message says how many were held back (`+12 autres`).
- **Daily cap** for the installation (default 100, 1 to 10,000 messages a
  UTC day): the message that reaches it says so; then everything is
  `suppressed` until the next day.
- Each attempt is kept in a delivery log (the last 30 days, at most
  10,000 rows), read in the console: time, trigger, recipient, the phone
  number masked (`+41 79 *** ** 67`), status (`sent`, `failed`,
  `suppressed`, `expired`), the provider's error and its message ID.

### 5. Providers

The provider is a setting, not a dependency of the product:

- `twilio`: `POST https://api.twilio.com/2010-04-01/Accounts/{sid}/Messages.json`
  (account SID, sender number or Messaging Service `MG…`, auth token).
- `http`: a generic HTTPS gateway, for a Swiss or European operator
  (Swisscom Enterprise SMS, ASPSMS, Infomaniak, seven.io…) or the
  customer's own gateway: an `https://` URL (`http://` on loopback only),
  never a service of the BastionOS stack (amended 2026-12-10, ADR-0050),
  JSON or form body built from a template with `{{to}}`, `{{from}}`,
  `{{message}}` (each escaped for the body's type), and the secret sent as
  `Authorization: Bearer`, as a named header, or as HTTP basic auth with a
  username. A 2xx answer is a success.

The provider's secret (Twilio's auth token, the gateway's token or
password) is kept in OpenBao under the system organization
(`orgs/<system>/sms-alerts/provider`), set apart, never returned, and
destroyed when the provider changes kind. Without OpenBao, nothing is
sent and the settings say why. Recipients' numbers are E.164
(`+41791234567`) and stored in the database: they are contact details,
not secrets, but are only shown to the holders of
`installation:alerts:read`.

A test message (`POST /sms-alerts/test`) goes to one recipient, audited,
and counts towards the daily cap.

### 6. Where the code is

- **Core** (`bastionos`): the contract, the `sms-alerts` feature and its
  permissions, the console page, and `smsalert.Service`, the interface the
  API handlers call. `api.Server.SMSAlerts` is nil in Community: the
  handlers answer `EDITION_REQUIRED`. `ext.Host` gains `KV` (OpenBao KV,
  nil without OpenBao) for the Enterprise build.
- **Enterprise** (`bastionos-premium/enterprise/controlplane/smsalerts`):
  the store, the providers, the delivery loop (a lease lets one control
  plane replica send at a time, as the audit export does) and its tables,
  in the premium migration `0002_sms_alerts.sql` (0001 is the branding, ADR-0104)
  (`enterprise_schema_migrations`). No core migration.
- Every change of the settings, of the secret and every test is audited
  (`bastionos.audit.admin.change/v1`, resource `sms_alerts`); a provider
  that starts failing, or recovers, is audited
  (`bastionos.audit.admin.sms_alerts.failing/v1`, `.recovered/v1`), as the
  audit export's destinations are.

### 7. At expiry

As for every Enterprise function (ADR-0098 §2): once the license no longer
opens `sms-alerts`, the settings stay readable and can be disabled, no
change is accepted, and **no message is sent**: the delivery loop checks
the feature before each pass. The cursor keeps moving, so importing a
license later does not send the backlog.

## Acceptance criteria

- Community: every `/sms-alerts` operation answers 403 `EDITION_REQUIRED`
  with `feature: sms-alerts`, `edition: standard`; Basic the same for the
  changes.
- Standard: a panic freeze sends one SMS to each recipient of `panic`
  within 10 seconds; the message holds no command text; a second freeze
  within the cooldown is `suppressed` and counted in the next message.
- Eleven failed sign-ins in 10 minutes with the default threshold send one
  `login_failures` message, not eleven.
- The daily cap stops sending and says so once.
- A provider answering 5xx or unreachable: the event is retried at the
  next pass, backoff up to 5 minutes, and recorded `expired` after one
  hour; a 4xx answer is `failed` at once and not retried.
- Two control planes: each event gives one SMS per recipient.
- The provider's secret is never in an API answer, a log line or an audit
  event.

## Alternatives considered

- **SMS one-time passwords as a second factor**: rejected (§1).
- **A hook in each place that acts** (panic, gateways, sign-in): faster
  by a few seconds, but a new failure path in the code that must never
  fail, and alerts lost on a crash between the act and the hook.
- **E-mail alerts first**: useful and planned separately (Community),
  but the product owner asked for SMS; the trigger list and the delivery
  loop are written so that an e-mail channel can reuse them.
- **One built-in Swiss provider** (Swisscom, ASPSMS): their public APIs
  change (ASPSMS's JSON API is "legacy"), and any of them is reached
  through the `http` provider without new code.

## Not done here

- Alerts on Security Intelligence findings and Operations & HA incidents:
  those modules do not record their findings and incidents in the audit
  chain yet.
- Delivery receipts (the provider's callback that a phone received the
  message).
- Per-organization recipients: the alerts are the installation's.
