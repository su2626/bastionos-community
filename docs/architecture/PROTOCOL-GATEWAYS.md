# Protocol gateways

## Separate gateway services
- SSH gateway: native SSH, SFTP and optional SCP, remote relay hops, terminal replay, participant-controlled SSH sharing and session monitoring.
- Native database gateway: PostgreSQL, MySQL/MariaDB initially; later Redis/Valkey, MongoDB, SQL Server and Oracle as feasible. Clients include psql, DBeaver, pgAdmin and native drivers.
- Browser database workbench: separate UX backed by the same policy and audit APIs.
- Control plane issues short-lived scope-bound grants; gateways authenticate grants and never accept untrusted asset choices.
- OpenBao provides scoped secrets without disclosing target credentials to callers.

## Gateway security
- Enforce mTLS or authenticated TLS where suitable, tenant isolation, least privilege and no fail-open when authorization services fail.
- Record connection lifecycle, command, transfer and database query metadata where protocol permits.
- Keep recordings and audit exports separate from operational logs; handle sensitive fields and retention.
- Use streaming backpressure and explicit degraded-mode policy if audit persistence fails.
- Treat native SQL protocols as stateful. Failover allows new connections; active transactions may be interrupted.

## HA
Replicas, TCP load-balancing, readiness, drain, session affinity where necessary, reconciliation and reconnect behavior in Compose/Helm.
