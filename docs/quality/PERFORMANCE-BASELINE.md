# Performance baseline

The reference measures of P3: what users see on a Compose stack under a
known load. They are a baseline to compare releases against, not a sizing
guide: everything ran on one small machine, the load client included.

## How it runs

```sh
./scripts/dev-secrets.sh
docker compose -f deploy/compose/compose.yaml -f deploy/compose/compose.ha.yaml up -d --build --wait
./scripts/perf-baseline.sh      # BASTION_PERF_SESSIONS=40 BASTION_PERF_SECONDS=20 by default
```

`TestPerformanceBaseline` (`services/ssh-gateway/e2e/perf_test.go`) creates an
administrator, an organization, 40 members without a second factor and the
policies they need, against a real OpenSSH server and a real PostgreSQL
server, then measures five things in turn:

1. **API**: a page of 50 assets (created first) read on 8 connections
   through the web front end (both control planes).
2. **SSH sign-in**: each member signs in with a password, through either
   gateway, and gets a shell prompt on the target.
3. **Typing**: every open session types a short command each second, all
   at once; the round trip is the time from the keys to the command's
   output, timed to the byte.
4. **Output throughput**: 64 MiB of random output read from one session,
   then from four at once on one gateway. The gateway records every byte.
5. **Database**: `SELECT 1` on 16 connections (8 per database gateway),
   sent with the simple protocol, then as a prepared statement executed
   again and again (each execution recorded too, ADR-0068); then one result
   of 10,000 rows.

Each measure is printed with the prefix `measured:`.

## Baseline, 2026-11-20

Machine: 4 vCPU (Intel Xeon at 2.3 GHz), 16 GB, one virtual machine running
the whole stack with two control planes, two SSH gateways and two database
gateways, the targets and the load client. Two runs, the second in brackets.

| Measure | Result |
| --- | --- |
| API, a page of 50 assets, 8 connections | 422 requests/s; p50 18 ms, p95 35 ms, p99 49 ms (third run, the first two read a page of one asset) |
| SSH sign-in, 40 members in waves of 15 | p50 0.83 s, p95 1.57 s (0.75 s, 1.59 s) |
| SSH sign-in to the shell prompt | p50 0.87 s, p95 1.60 s (0.82 s, 1.64 s) |
| 40 sessions typing a command each second | p50 63 ms, p95 106 ms, p99 127 ms (61, 102, 116); none lost; p50 55 ms, p95 80 ms with grouped reports |
| Same with 5 sessions | p50 10 ms, p95 17 ms |
| Output of one session, recorded | 24 to 30 MiB/s |
| Output of 4 sessions at once, one gateway | 41 to 48 MiB/s in all |
| Database sign-in through the gateway | 42 to 62 ms |
| `SELECT 1`, 16 connections, two gateways, each recorded | 589 statements/s; p50 24 ms, p95 40 ms, p99 68 ms (third run); 860/s, p50 16 ms with grouped reports |
| 10,000 rows through the gateway | 15 to 47 ms |

No request, statement or keystroke failed in any run; the test fails if one
does.

## What the numbers show

- **Commands and statements of one organization share its audit chain.**
  Each command line and each statement is recorded before the user sees its
  output (ADR-0025, ADR-0049), as an event of the organization's hash chain,
  appended under a lock per organization held until commit (ADR-0021). On
  a test database the recording of one report at a time topped out at about
  300 reports a second for one organization. Since 2026-11-20 the reports
  that arrive together share one transaction and one turn of the lock
  (ADR-0021): about 650 a second on the same database. On the stack, which
  shares this machine's four cores with the load client, statements went
  from 589 to 860 a second (p50 24 to 16 ms) and the typing round trip of
  40 sessions from 66 to 55 ms. What remains of the typing round trip is
  mostly the machine: 40 commands typed at the same instant, each run by
  the target and recorded by the gateway, with the cores 80 % busy.
- **Sign-ins from one address were limited to 20 a minute**
  (`auth.Config.AttemptsPerMinute`), successful ones included, for every
  user of that address: many users behind one NAT address signing in at the
  same moment (an office at 9 o'clock) waited for the next minute. The test
  signs in in waves of 15 a minute for that reason. Since 2026-11-20 only
  failed attempts count, and the limit is a setting
  (`BASTION_LOGIN_ATTEMPTS_PER_MINUTE`, ADR-0019).
- **A sign-in takes most of a second**: the password check (a deliberately
  slow hash), the connection decision, the target's sign-in and the start
  of the recording. 15 sign-ins at once roughly double it.
- **Output is bounded by the recording.** One session's output goes at 24 to
  30 MiB/s through a gateway that records it; four sessions share less than
  twice that on one gateway of this machine.
- **Every statement and every execution is recorded.** The figures come
  from the simple protocol, each statement a Query the gateway records. The
  same load measured 13,600 statements a second when the client reused a
  prepared statement, whose later executions the gateway did not record
  then. Since ADR-0068 it records each execution: with grouped reports, on a
  4 vCPU development machine, a reused prepared statement went at 1,007 and
  1,129 executions a second (p50 14 and 13 ms), beside 1,035 and 1,224
  statements a second with the simple protocol, in two runs.
- **Results are not slowed**: 10,000 rows come back in 15 to 47 ms.

## Next

Run it again for each release on the same machine and compare. A larger
run (hundreds of sessions, several source addresses, a separate load
machine) belongs to the sizing guide of P5.
