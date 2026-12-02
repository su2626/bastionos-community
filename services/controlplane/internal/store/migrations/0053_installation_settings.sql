-- 0053: installation settings (ADR-0047).
--
-- One row of settings that hold for the whole installation, changed in the
-- console by holders of installation:panic:configure:
-- gateway_loss_limit_seconds is how long a gateway keeps an open connection
-- while the control plane does not answer its heartbeats (0 never ends it;
-- NULL leaves each gateway's BASTION_*_CONTROLPLANE_LOSS_LIMIT);
-- openbao_seal_allowed offers "freeze BastionOS and OpenBao", which seals
-- OpenBao, for an OpenBao dedicated to BastionOS only.

CREATE TABLE installation_settings (
  id                          boolean PRIMARY KEY DEFAULT true CHECK (id),
  gateway_loss_limit_seconds  integer CHECK (gateway_loss_limit_seconds = 0 OR gateway_loss_limit_seconds BETWEEN 30 AND 86400),
  openbao_seal_allowed        boolean NOT NULL DEFAULT false,
  updated_by                  uuid REFERENCES users(id),
  updated_at                  timestamptz
);
INSERT INTO installation_settings (id) VALUES (true);

GRANT SELECT ON installation_settings TO bastionos_app;
GRANT UPDATE (gateway_loss_limit_seconds, openbao_seal_allowed, updated_by, updated_at) ON installation_settings TO bastionos_app;
