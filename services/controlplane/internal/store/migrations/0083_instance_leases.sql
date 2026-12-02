-- 0083: instance leases (ADR-0114).
--
-- A Community installation runs one instance of each service. The instance
-- serving holds its kind's lease ('controlplane', or a gateway's kind),
-- renewed well before expires_at; another instance of the same kind does
-- not serve while it is held. The Enterprise build takes none.

CREATE TABLE instance_leases (
  kind       text PRIMARY KEY CHECK (kind ~ '^[a-z][a-z0-9-]{0,62}$'),
  holder     text NOT NULL CHECK (length(holder) BETWEEN 1 AND 300),
  expires_at timestamptz NOT NULL
);

GRANT SELECT, INSERT, UPDATE, DELETE ON instance_leases TO bastionos_app;
