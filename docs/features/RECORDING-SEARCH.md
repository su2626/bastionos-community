# Search in session recordings

Status: **implemented** (1.5.9). Decision:
[ADR-0122](../adr/0122-search-in-recordings.md).

**Availability:** Community. No license is needed.

An auditor types `rm -rf`, a table name or a host name and finds every
session whose terminal displayed it or whose commands hold it, with the
moment of each hit; **replay from here** opens the recording at that
moment.

## 1. What is searched

| Source | What | Where the hit leads |
|---|---|---|
| Terminal recordings (SSH shells and commands, telnet, Kubernetes exec and attach) | Each line the terminal displayed, as it ended on screen: escape sequences dropped, carriage return, backspace, tab, erase-in-line, cursor left/right/column, delete and insert applied | The replay of the channel at the moment the line was complete |
| Command records ([SSH-COMMANDS](SSH-COMMANDS.md)) | Commands of channels, lines entered at a terminal, SQL statements, Redis and MongoDB commands | The replay of the channel when it has a stored recording, else the connection's commands |

Not searched: remote desktops (no text), keystrokes (never recorded: a
password typed without echo is in neither the recording nor the index).

Lines are redacted with the rules of command records before they are
kept (`NAME_PASSWORD=…`, `--password …`, `mysql -p…`, `user:secret@host`,
`Authorization: Bearer …`). Per recording, at most 50,000 lines of 2,000
characters and 8 MiB of text are kept; beyond, the recording is
`truncated` and the rest is replayed but not searchable.

## 2. Indexing

The control plane reads each stored recording once (it holds the
decryption right, as for replays), extracts its lines and stores them in
`recording_text` (migration 0091), with `recording_text_state` saying
`indexed`, `skipped` (remote desktop) or `failed` (does not decrypt or
was altered; tried again after a day). It does so at once when a gateway
reports a recording, and every 30 seconds for the others, newest first,
20 recordings per organization and round, without pause while a backlog
remains. After an upgrade, existing recordings are indexed the same way.

The text is a **plaintext copy** of what the terminals displayed, in
PostgreSQL and its backups (ADR-0122 §3):

- retention (`controlplane recordings purge`, ADR-0082) deletes the text
  of the recordings it purges, in the same transaction;
- `BASTION_RECORDING_SEARCH=off` (Compose) or
  `controlplane.recordingSearch: false` (Helm) indexes nothing and
  refuses searches; then
  `docker compose exec controlplane service recordings forget-text --apply`
  (or `controlplane recordings forget-text --apply [--org SLUG]` as the
  schema owner) deletes the text already kept. With search on, a
  `forget-text` makes the control plane index everything again.

### PostgreSQL's pg_trgm

Substring search uses trigram indexes (`recording_text_trgm`,
`commands_trgm`). Migration 0091 creates the `pg_trgm` extension when the
migration login may (a trusted extension since PostgreSQL 13: the owner
of the database may). Otherwise the control plane logs a warning at
startup and searches scan the organization's lines. To add them later,
as a superuser or the database owner:

```sql
CREATE EXTENSION IF NOT EXISTS pg_trgm;
CREATE INDEX IF NOT EXISTS recording_text_trgm ON recording_text USING gin (text gin_trgm_ops);
CREATE INDEX IF NOT EXISTS commands_trgm ON commands USING gin (command gin_trgm_ops);
```

## 3. API

`GET /api/v1/orgs/{orgId}/recording-search`

| Parameter | Meaning |
|---|---|
| `q` | Required, 3 to 200 characters, a substring ignoring case (`%` and `_` are text) |
| `user` | Part of the username or display name of the session's user |
| `asset` | Part of the asset's name or address |
| `protocol` | `ssh`, `telnet`, `postgresql`, … |
| `from`, `until` | RFC 3339 bounds of the session's authorization time |
| `limit`, `cursor` | 20 sessions a page (up to 100), newest first |

Answer: `items`, the sessions, each with `connection_id`, user, asset,
account, protocol, times, `hits` (every match of the session) and
`items`, its first 20 hits in time order (`kind` `output` or `command`,
`channel`, `at`, `offset_ms` when the channel has a stored recording,
`text`); `total` (sessions, up to 1,000), `total_exact`, `pending`
(stored recordings not indexed yet) and `next_cursor`.

- Permission `recordings:read` (`org_admin`, `org_auditor`,
  `org_supervisor`), or `installation:audit:read`. A supervisor finds
  only the sessions of the people they oversee (ADR-0069). Another
  organization gets `404`, a member without the permission `403`.
- `409 RECORDING_SEARCH_OFF`: search is turned off, or the control plane
  has no object storage or OpenBao to read recordings.
- Every search is audited as `bastionos.audit.recording.searched/v1`
  (actor, `q`, the filters, `sessions` found) in the transaction that
  reads the results. `forget-text` is audited as
  `bastionos.audit.admin.recording_text.forgotten/v1`.

## 4. Console

**Search recordings** in the Audit space (`/admin/recording-search`,
shown with `recordings:read` or `installation:audit:read`): a search
field (nothing is asked before 3 characters, then after a pause in the
typing, since each search is audited), user, asset, protocol and days,
kept in the address. Each session shows its user, account@asset,
protocol, start, number of hits and its hits: the moment in the
recording (`mm:ss`), **screen** or **command**, the channel, the line
with the text highlighted, and **replay from here**, which opens
`/admin/sessions/:id/recordings?channel=N&at=SECONDS`: the replay starts
there (shortened pauses taken into account) and is audited as any
replay. A hit with no recording links to the session's commands.

## 5. Tests

| Criterion | Test |
|---|---|
| Lines as the terminal showed them: corrected prompt, progress bar, readline insert, escape sequences split across events, tabs, full-screen moves, limits, redaction hook, desktops refused | `casttext.Test*` |
| Indexing (output with offsets, desktop skipped), output and command hits with their offsets, any case, table names, redacted secrets, LIKE characters as text, filters, `403`/`404`/`400`, search off, audit events, `forget-text` then indexed again, retention deletes the text and keeps the command | `service.TestRecordingSearch` |
| Console: nothing asked before 3 characters, sessions and hits, highlighting, replay link at the offset, command link, pending, search off, menu entry; replay opened at a moment; offset mapping over shortened pauses | `RecordingSearch.test.tsx`, `Recordings.test.tsx`, `Nav.test.tsx` |
| On the Compose stack: a session's output found with its offset (`e2e.TestSSHThroughTheGateway`); the lab below | `e2e.TestRecordingSearchLab` |

### Lab

On a Compose stack that is up (`./scripts/dev-secrets.sh`, then
`docker compose -f deploy/compose/compose.yaml up -d --build --wait`):

```sh
./scripts/lab-recording-search.sh            # or: ... my-user
```

It records, through the gateways, an SSH shell where `rm -rx` is
corrected to `rm -rf` with backspace, a table `invoices_<suffix>` is
printed, a progress bar ends at `copy 100%` and `PGPASSWORD` is set, and
a PostgreSQL session that creates and reads the table. It checks the
searches, then gives `lab-auditor` (an administrator of the organization)
a password, printed with the searches to try in the console.
