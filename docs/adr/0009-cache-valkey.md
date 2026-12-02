# ADR-0009: Valkey instead of Redis

- Status: Accepted (2026-11-17)
- Date: 2026-11-17

## Context
The reference stack names Redis. Redis 7.4 and later are licensed under
RSALv2/SSPLv1 (and AGPLv3 from Redis 8), which is problematic to redistribute
inside a proprietary product bundle. Valkey is the Linux Foundation fork of
Redis 7.2 under BSD-3-Clause and is protocol compatible.

## Decision
Use **Valkey** as the cache in Compose and Helm. The code talks the Redis
protocol (client library `github.com/redis/go-redis/v9`, BSD-2-Clause), so a
customer may point BastionOS at a compatible managed Redis service.
Valkey stores only rebuildable, short-lived data: rate limits, connection
tickets, UI session cache, distributed locks with expiry. Losing Valkey must
not lose audit data or authorization state.

## Alternatives considered
- Redis ≤ 7.2 (BSD): frozen, no security fixes long term.
- Redis 8 (AGPL option): copyleft obligations to review when bundled.
- No cache: PostgreSQL could hold tickets and rate limits, but at higher
  load cost. Kept as a fallback if Valkey proves unnecessary.

## Consequences
Documentation says "Valkey (or Redis-compatible)". The Redis/Valkey target
support in the database gateway is unaffected.
