# ADR-0122: Search in session recordings

- Status: Accepted (2026-12-12)
- Date: 2026-12-12
- Builds on: [ADR-0023](0023-session-recordings.md) (encrypted recordings),
  [ADR-0025](0025-command-records.md) (command records),
  [ADR-0069](0069-supervision-scopes.md) (supervision scope),
  [ADR-0082](0082-recording-retention.md) (recording retention)

## Context

An auditor who wants to know who ran `rm -rf`, or who touched the table
`invoices`, has two tools today: the command history (EP-AUD-02), which
holds the lines users entered and the statements of database sessions,
and the replay of one recording at a time. What a session *displayed*
(the output of a script, a file shown with `cat`, a `psql` session over
SSH, a confirmation prompt) can only be found by replaying every
recording from the start.

Recordings are encrypted with a data key per recording (ADR-0023): the
control plane can decrypt them (it does so for replays), the database
holds nothing of their content. Searching them means keeping their text
somewhere it can be searched.

## Decision

### 1. Edition

Community. Recording, auditing and the replay are core requirements
(ENGINEERING-RULES); finding something in what is already recorded is
part of auditing, not an Enterprise extension.

### 2. What is indexed

The control plane extracts the **text lines** of each stored terminal
recording (SSH shells and commands, telnet, Kubernetes exec and attach):

- The asciicast output is run through a small line model: control
  sequences (CSI, OSC, other escapes) are dropped; carriage return,
  backspace, tab, erase-in-line, cursor left/right/column, delete and
  insert characters are applied, so that a line edited at the prompt or a
  progress bar ends as the terminal showed it. A cursor move to another
  row ends the line (full-screen programs give fragments, not garbage
  across rows).
- Each line keeps the offset, in milliseconds from the start of the
  recording, of the output that ended it: the moment the replay shows it.
- Lines are redacted with the command-line rules (`cmdpolicy.Redact`):
  `NAME_PASSWORD=…`, `--password …`, `mysql -p…`, `user:secret@host`,
  `Authorization: Bearer …`. A courtesy, as for commands: the recording
  keeps what was displayed.
- Bounded per recording: 50,000 lines, 2,000 characters per line, 8 MiB
  of text; beyond, the recording is marked `truncated` and the rest is
  not searchable (it is still replayed whole).
- Remote desktop recordings (Guacamole) hold no text: they are marked
  `skipped`.

Keystrokes are still never recorded: a password typed without echo is
not in the recording, so not in the index.

### 3. Where the text is kept

In PostgreSQL, table `recording_text` (migration 0091), one row per
line, under the tenant row-level security of every other table, with
`recording_text_state` saying for each recording whether it was
`indexed`, `skipped` or `failed`.

This is a **plaintext copy** of what the terminals displayed, kept as
long as the recording. It changes threat T15: someone who reads the
database (a backup, a stolen dump) reads the text of the recordings,
where before they found only encrypted data keys. This is accepted as
the cost of the function, with:

- `BASTION_RECORDING_SEARCH=off` (Compose) or
  `controlplane.recordingSearch: false` (Helm) indexes nothing and
  refuses searches (`409 RECORDING_SEARCH_OFF`);
  `controlplane recordings forget-text` then deletes the text already
  kept (schema owner);
- retention: `controlplane recordings purge` deletes the text of the
  recordings it purges, in the same transaction that marks them;
- the application role may only read and insert text rows; deleting
  them is the schema owner's (retention, `forget-text`).

Searchable encryption (blind indexes, encrypted n-grams) was set aside:
it gives up substring search (`rm -rf`, `invoices`, `/etc/shadow`) or
leaks the same through the n-gram frequencies.

### 4. When

A background loop of the control plane indexes stored recordings that
have no state yet, newest first, 20 at a time, every 30 seconds and at
once after a gateway reports a recording. After an upgrade, existing
recordings are indexed the same way, newest first. A recording that
cannot be decrypted or is altered is marked `failed` (it would also
fail its replay); a storage or OpenBao outage leaves it for the next
round. One control plane runs in Community (ADR-0114); in the
Enterprise build replicas take rows with `FOR UPDATE SKIP LOCKED` on the
state insert, so two never index the same recording at once.

Indexing decrypts recordings without a viewer: it is not a replay and is
not audited per recording; the control plane logs each run (counts
only).

### 5. Searching

`GET /orgs/{orgId}/recording-search?q=…` with `user`, `asset`,
`protocol`, `from`, `until`, `limit`, `cursor`:

- `q` is a substring, ignoring case, of 3 to 200 characters. It is
  matched against the recorded lines **and** the command records of the
  organization (SQL statements, Redis and MongoDB commands, lines
  entered at a terminal), so that a table name is found in a database
  session, which has no terminal recording.
- Results are **sessions** (connections), newest first, each with its
  number of hits and its first 20 hits in time order: kind (`output` or
  `command`), channel, time, text, and, when the channel has a stored
  recording, `offset_ms` to open the replay at that moment.
- Permission `recordings:read` (which implies `sessions:read`), or
  `installation:audit:read`; a supervisor searches the sessions of the
  people they oversee only (ADR-0069). Other organizations get `404`.
- Every search is audited (`bastionos.audit.recording.searched/v1`,
  with the query, the filters and the number of sessions found), in the
  transaction that reads the results: searching reveals content, as a
  replay does.
- `pending` in the answer counts the stored recordings not indexed yet,
  so that the console can say the results may be incomplete.

PostgreSQL's `pg_trgm` extension makes substring search use an index
(GIN on the lines and on the commands). The migration creates it when
the migration login may (it is a trusted extension since PostgreSQL 13);
when it may not, the indexes are not created and searches scan the
organization's rows, which stays usable for small installations. The
control plane says so in its log at startup.

### 6. Console

Audit space, *Search recordings*: a search box with the filters of the
command history, the sessions found with their hits highlighted, and
*Replay from here* on each hit with a recording, which opens the
recording at that moment (the replay is audited as before). The replay
page accepts `?channel=N&at=SECONDS`.

## Consequences

- The database grows with the text of the recordings: about the size of
  what the terminals displayed (compressed by PostgreSQL TOAST), plus
  the trigram indexes, about three times the text.
- A search that only matches database statements finds sessions with no
  replay: the hits link to the connection's commands.
- Full-screen programs (`vim`, `top`) give fragments; their text is
  searchable, their layout is not.

## Acceptance

- `rm -rf` typed at a prompt, corrected with backspace, is found at the
  offset of the line; a progress bar ends as its last state.
- A search finds a table name in a SQL session and in the output of a
  `psql` session over SSH, and a word in the output of a command.
- Another organization, a member without `recordings:read`, and a
  supervisor outside their scope find nothing; every search is audited.
- Retention deletes the text of purged recordings; `forget-text`
  deletes all of it; with `BASTION_RECORDING_SEARCH=off` nothing is
  indexed and searches are refused.
- The console opens the replay at the hit.
