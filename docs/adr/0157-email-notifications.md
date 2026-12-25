# ADR-0157: E-mail notifications through one SMTP relay

- Status: Accepted
- Date: 2026-12-21
- Builds on: [ADR-0101](0101-sms-alerts.md) (security alerts read from the
  audit chain), [ADR-0127](0127-notice-before-an-access-ends.md) (access
  end notice), [ADR-0119](0119-target-address-guard.md) (target guard),
  [ADR-0156](0156-hosts-time-from-the-console.md) (system settings)

## Context

The core sent no e-mail. The administrators want to be told of forbidden
commands and other security events, the reviewers of the requests waiting
for them, and the users of their own access: granted, refused, ending soon,
ended. Only premium modules mailed, each with its own relay (Access
Workflow's channels, the Compliance Center's `BASTION_SMTP_URL`).

## Decision

1. **One relay for the installation** (Settings > e-mail, Community,
   migration 0107, `smtp_settings`): host, port, `starttls` or `tls`,
   optional user and password, sender address and name, default language
   (fr, en). Read with `installation:system:read`, changed with
   `installation:system:write`, audited
   (`bastionos.audit.installation.smtp_changed/v1`). Plain SMTP is never
   used: STARTTLS is required or TLS starts the connection, and the
   certificate is checked against the system's roots plus
   `BASTION_SMTP_CA_FILE`. The password is sealed like the second factors
   (local key or OpenBao Transit) and never returned; it serves only the
   relay and the user it was typed for, and is asked again when the host,
   the port, the security or the user name changes (2026-12-24). The connection goes
   through the target guard: no loopback, no service of the stack. A test
   e-mail (`POST /installation/smtp/test`) is audited with the relay's
   answer. The same rule holds for every stored secret the control plane
   or a module sends out: directories (ADR-0029), audit export (ADR-0050),
   SMS gateway (ADR-0101), RADIUS (ADR-0102), OpenID Connect providers and
   Access Workflow's channels. Where the secret has its own endpoint, the
   change removes it; elsewhere the change is refused without it.
2. **Rules per organization** (Console > Notifications,
   `notification_rules`, read and changed with `organization:update` or
   the installation's organization rights, audited): for each of 14
   events, on or off, and its recipients: the person concerned, the
   reviewers, the organization's administrators (`org_admin`, direct or
   by group; never told of their own act), named members, groups and up
   to 20 addresses. Without a row, the default: the person for their own
   access, the reviewers for a request to decide, the administrators for
   the rest, all on.
   - Security: command denied, command run under an alert rule, session
     terminated, a burst of failed sign-ins (5 in 10 minutes, one e-mail
     per burst), panic mode, audit export failing.
   - Requests to decide: a command and a connection to approve (from
     `command_reviews` and `connection_reviews`, once each), a new Access
     Workflow request.
   - Users: a request approved, denied or expired; access granted (a new
     allow policy naming them, or an Access Workflow grant); refused (an
     Access Workflow denial); ending within 7 days (ADR-0127); ended.
3. **Reading the events.** Every 15 seconds, one control plane (a lease on
   `smtp_settings`; several run in high availability) reads each
   organization's audit chain after its cursor (`notification_cursors`),
   the pending reviews and the policies granted or ended since its last
   pass, and queues one message per recipient in `mail_outbox`, in the
   recipient's language. Cursor and messages move in one transaction:
   nothing is lost or queued twice. With the relay off, nothing is queued
   and the cursors keep up: turning it on does not send the past.
4. **Sending.** The outbox is sent with retries (after 1, 5, 15 minutes,
   1, 3, 6 hours; at most 6 attempts; given up after 24 hours). A 5xx
   answer gives up at once. A relay that cannot be reached stops the pass;
   its first failure is audited (`smtp_failing`, then `smtp_recovered`)
   and shown in the console. Messages are plain text, marked
   `Auto-Submitted`, with the console's link (`BASTION_PUBLIC_URL`). The
   console lists the last messages (`GET /orgs/{orgId}/mail-outbox`,
   never their text), kept 30 days.

## Consequences

- An installation tells its people by e-mail without a premium module.
- The rules of the system organization serve the installation's own
  events (failed sign-ins before any organization, export failures).
- An Access Workflow channel that mails as well sends a second message for
  the same request; turning one of the two off is the administrator's
  choice.
- A relay on the host's loopback is refused by the target guard: use the
  host's address on the Docker network.
