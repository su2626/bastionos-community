-- 0069: account push (ADR-0086, docs/features/PASSWORD-ROTATION.md §10).
--
-- A rotation may be made through another account of the same asset, a
-- privileged one: the gateway signs in with that account's secret and sets
-- the new password (or adds the new key) of the rotated account as
-- administrator, creating the account on the target first when asked. The
-- rotated account then needs no current secret: this is how an account
-- BastionOS just created gets its first one. The terminal ticket of such a
-- rotation names the privileged account, so the access decision is made
-- for the account the gateway signs in as.

ALTER TABLE account_rotations
  ADD COLUMN via_account_id uuid,
  ADD COLUMN create_account boolean NOT NULL DEFAULT false,
  ADD FOREIGN KEY (org_id, via_account_id) REFERENCES accounts (org_id, id) ON DELETE CASCADE,
  ADD CONSTRAINT account_rotations_via CHECK (via_account_id IS DISTINCT FROM account_id
    AND (NOT create_account OR via_account_id IS NOT NULL));
-- account_rotations has a table-wide INSERT grant (migration 0058): the
-- new columns are written by the application role as the others are.
