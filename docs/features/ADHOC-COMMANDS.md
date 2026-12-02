# Ad hoc commands

One command sent to several SSH accounts at once from the console, each
one's output and exit status shown as it arrives. Decision:
[ADR-0035](../adr/0035-adhoc-commands.md).

## 1. What a user does

1. Opens **Ad hoc commands** (`/adhoc`; rail `ADH`, classic menu
   "Ad hoc commands").
2. Picks accounts in the tree of the assets they may reach
   (`GET /my-targets`): search by name or address, tick accounts one by
   one, a whole folder at any depth, or every account shown; at most 500.
   Accounts that only allow files (no `connect`) cannot be picked.
3. Types the command (up to 4,096 bytes) and runs it. Each account's
   shell runs it without a terminal and without input, as
   `ssh host 'command'` would.
4. Reads each target's state (waiting, running, exit code, refused with
   the reason or the command policy, error) and output, all or only the
   failures and refusals; stops what is still running if needed.
5. Finds the run later in the history: own runs, or every run with
   `sessions:read`, with each target's outcome and, for auditors, a link
   to the connection's commands and recording.

## 2. Rules

| Rule | How |
| --- | --- |
| Who may run what | The access policies, as for a shell: the account must be allowed with the `connect` action. No new permission. |
| Command policies | Checked when the run is created (refused targets are not opened) and by the gateway before the command is sent. |
| What runs | The run's command, read by the control plane when the ticket is redeemed. The browser never sends a command. |
| Audit | `adhoc.run` per run (command redacted, counts); for each target, the usual `access.decision`, `session.started`, `session.command` (with exit status) and `session.ended`. |
| Recording | Each target's output is recorded like any SSH channel. |
| Session | Tickets are issued only to the console session that created the run, for targets not refused and not yet opened. The first ticket redeemed claims its target: the command runs once on each target. |
| Limits | 500 targets per run, 50 tickets per call, 10 commands at once from a page, 64 KiB of output shown per target (the recording keeps everything). |

## 3. API

| Operation | Purpose |
| --- | --- |
| `POST /orgs/{orgId}/adhoc-runs` | Create a run: `command`, `account_ids`. Answers each target's refusal, if any. |
| `GET /orgs/{orgId}/adhoc-runs` | Runs, newest first, paged (`limit`, `cursor`). |
| `GET /orgs/{orgId}/adhoc-runs/{runId}` | A run with each target's refusal, connection, state and exit status. |
| `POST /orgs/{orgId}/adhoc-runs/{runId}/tickets` | Tickets of mode `exec` for up to 50 targets (`Cache-Control: no-store`). |

The gateway redeems an `exec` ticket on `POST /internal/v1/gateway/terminal`
with `"exec": true`; the grant carries `mode: exec` and `command`.

## 4. Tests

- Control plane: `internal/service/adhoc_test.go` (refusals by access and
  by command policy, invalid runs, tickets bound to the session, redeemed
  once, a gateway without exec refused, the decision taken again at
  redemption, history visibility, audit without secrets).
- Gateway: `TestWebExec`, `TestWebExecRefusals` (output, recording,
  exit status, command records, a refused command never sent).
- End to end: `TestSSHThroughTheGateway` runs an ad hoc command on a real
  OpenSSH server through the console's origin and checks the run's record.
- Console: `src/lib/adhoc.test.ts`, `src/pages/Adhoc.test.tsx`.
