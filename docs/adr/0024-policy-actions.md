# ADR-0024: Actions of access policies

- Status: Accepted (2026-11-18)
- Date: 2026-11-18

## Context

EP-SSH-03 brings SFTP with upload and download permissions. ADR-0005
already names the actions a decision carries (connect, upload, download,
copy/paste, share), but access policies (ADR-0006, EP-AUTHZ-02) decide
only whether a connection is allowed. A policy must be able to grant file
transfers without a shell, or a shell without transfers, and to take one
action away from a group without refusing the whole connection.

## Decision

- **Actions.** A policy carries a non-empty set of actions:
  - `connect`: shells and commands (and a terminal);
  - `download`: reading the target's files over SFTP;
  - `upload`: sending files and changing the target's files over SFTP
    (writing, removing, renaming, creating directories, changing
    attributes).
  Copy/paste and sharing come with the protocols that have them.
- **Evaluation.** The actions of a connection are those of the applicable
  allows **minus** those of the applicable denies. No action left denies
  the connection (`denied_by_policy` when a deny matched, otherwise
  `no_matching_policy`). A deny with every action is the deny of
  ADR-0006 and still always wins.
- **Defaults.** A policy written without actions: an allow grants
  `connect` only, a deny takes every action. Existing policies are
  migrated the same way, which keeps what they did: SFTP was refused
  before, and a deny refused the connection.
- **Cited policies.** A denied decision cites the denies that matched; an
  allowed one cites the allows that matched and the denies that took
  actions away.
- **Enforcement.** The control plane returns the actions in the grant and
  records them on the connection and in `access.decision`. The gateway
  enforces them: without `connect`, `pty-req`, `shell` and `exec` are
  refused; SFTP needs `download` or `upload`, and each SFTP request is
  checked against them (EP-SSH-03). A grant without actions relays
  nothing. A gateway says it enforces actions when it asks for a
  connection (`enforces_actions`); a grant without `connect` is refused
  to one that does not (`409 GATEWAY_OUTDATED`), so a gateway of a
  previous version still serving during a rolling upgrade never relays a
  shell to a user who has only file transfers.

## Consequences

- Granting an action never needs a deny to be weakened; taking one away
  never needs an allow to be rewritten.
- The properties of ADR-0006 still hold, now over sets: narrowing or
  removing an allow never grants an action, narrowing or removing a deny
  never takes one away, and fewer actions on an allow never grant more.
  `TestEvaluateProperties` checks them on 20,000 random cases.
- A shell can still move files (`cat`, `base64`); `connect` therefore
  implies the ability to read and write what the account can. Upload and
  download permissions restrict SFTP, which is audited per file; they are
  not a data-loss-prevention boundary for users who also have a shell.
- Legacy SCP (`scp -O`) runs as a command: it needs `connect` and is not
  audited per file. OpenSSH 9.0 and later use SFTP for `scp`.
