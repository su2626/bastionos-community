-- 0104: service accounts (ADR-0153).
--
-- A service account is an account of an asset that BastionOS keeps for its
-- own use: it pushes the secrets of the asset's other accounts (ADR-0086)
-- and is never offered to a person. No access policy grants it, no session
-- opens on it, My access never lists it. It is privileged and signs in
-- with an SSH certificate OpenBao signs for each connection (ADR-0120) on
-- a server that trusts the organization's authority, or with a password
-- or an SSH key held in OpenBao, its own to that asset: never a reusable account's shared secret (ADR-0028), so one
-- service account's secret opens one asset. An asset has at most one
-- active service account.

ALTER TABLE accounts
  ADD COLUMN service_account boolean NOT NULL DEFAULT false,
  ADD CONSTRAINT accounts_service_account CHECK (NOT service_account
    OR (privileged AND credential_type IN ('certificate', 'password', 'ssh_key') AND NOT secret_from_template));

CREATE UNIQUE INDEX accounts_one_service_account ON accounts (org_id, asset_id)
  WHERE service_account AND status = 'active';

GRANT INSERT (service_account) ON accounts TO bastionos_app;
GRANT UPDATE (service_account) ON accounts TO bastionos_app;

-- A service account rotates its own secret (ADR-0153) as soon as a person
-- stores it: the rotation waits in the queue of module rotations
-- (migration 0065) under the name service-accounts, run as that person.
ALTER TABLE account_rotations DROP CONSTRAINT account_rotations_module_check;
ALTER TABLE account_rotations ADD CONSTRAINT account_rotations_module_check
  CHECK (module IN ('secrets-autopilot', 'service-accounts'));
