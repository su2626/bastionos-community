-- 0008: account secrets (EP-SEC-02). The secret itself lives in OpenBao
-- KV v2, never in PostgreSQL; the account records where and since when.
--
-- * secret_ref is "orgs/<org>/accounts/<account>@<version>": the path
--   inside the configured KV v2 mount and the version written. The mount
--   comes from configuration, so moving it does not rewrite rows.
-- * secret_updated_at is set together with secret_ref and cleared with it.
-- * The application role may now write both columns; only the secrets
--   service does (package inventory, secrets.go), never the inventory API.

ALTER TABLE accounts
  ADD COLUMN secret_updated_at timestamptz,
  ADD CONSTRAINT accounts_secret_ref_format
    CHECK (secret_ref IS NULL OR secret_ref ~ '^orgs/[0-9a-f-]{36}/accounts/[0-9a-f-]{36}@[1-9][0-9]{0,9}$'),
  ADD CONSTRAINT accounts_secret_set_together
    CHECK ((secret_ref IS NULL) = (secret_updated_at IS NULL));

GRANT UPDATE (secret_ref, secret_updated_at) ON accounts TO bastionos_app;
