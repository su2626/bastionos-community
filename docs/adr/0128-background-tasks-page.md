# ADR-0128: A page of the background tasks

- Status: Accepted (2026-12-14)
- Date: 2026-12-14
- Builds on: [ADR-0063](0063-audit-retention.md) (audit retention),
  [ADR-0080](0080-module-operations-state.md) (Operations & HA),
  [ADR-0082](0082-recording-retention.md) (recording retention)

## Context

The control plane runs about ten loops of its own: signed audit
checkpoints, scheduled directory runs, lost connections, unreported
rotations, expired command reviews, recording indexing, the access end
notice (ADR-0127), the purge of module grants, the update check; and two
retention jobs run beside it, once a day, with the schema owner's login.
Whether they run, and whether their last run worked, was only in the
container logs. Other bastions show a list of their periodic tasks with
their last and next run. Operations & HA (Ultimate) watches the
installation's health, not these loops, and is not in every edition.

## Decision

1. **Every edition.** Knowing whether the installation's own work runs is
   part of operating it.
2. **One row per task** in `background_tasks` (migration 0095), global, no
   row-level security: last start and end, outcome (`ok` or `failed`),
   what the run handled (`last_count`), the last failure's time and
   message (300 characters, first line, the message the loop logs), and
   counts of runs and failures. Each loop writes its row after each pass
   (`tasks.Recorder.Done`), through the application role; a failure to
   write is logged and never stops the loop. The retention jobs record
   their scheduled runs with `--apply`, not their dry runs.
3. **A fixed catalog** (`tasks.Catalog`) names the tasks and their
   interval, so that a task with no row shows as "never ran": turned off
   (retention `off`, update check off, recording search off), not
   configured (no OpenBao, no bucket) or not due yet. A task is **late**
   when no run ended for more than twice its interval and five minutes.
4. **Read-only API and page.** `GET /system/tasks`, with
   `installation:operations:read` (installation administrators and
   auditors); the console's Console › System › Background tasks lists
   them, refreshed every 30 seconds. Nothing starts a task from the
   console: each runs on its own schedule.
5. **Out of the catalog for now**: the OpenBao token renewal (continuous,
   in the shared OpenBao client), the gateways' own loops, and the
   premium modules' schedulers, which have their own pages.

## Consequences

- Up to ten small updates a minute on `background_tasks`.
- A loop that stops (a stuck control plane, a retention container that
  exited) shows as late; one that never started shows as never ran.
- A failure message is shown to installation administrators and
  auditors; it is the one the control plane logs, which never holds a
  secret.
