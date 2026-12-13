-- 0092: guest links to a shared session (ADR-0123).
--
-- The user of an open SSH or Telnet connection invites someone without an
-- account through a link. A guest invitation is a connection_shares row
-- without user_id and with a guest_name. The link's secret and the claim
-- of the one browser that opened it are stored as SHA-256 hashes only.
-- The user admits the guest before they see anything. A guest's join has
-- no user and no console session. The organization chooses whether guest
-- links exist, and whether guests may be given control.

ALTER TABLE organizations ADD COLUMN guest_shares text NOT NULL DEFAULT 'control'
  CHECK (guest_shares IN ('off', 'observe', 'control'));
GRANT UPDATE (guest_shares) ON organizations TO bastionos_app;

ALTER TABLE connection_shares ALTER COLUMN user_id DROP NOT NULL;
ALTER TABLE connection_shares
  ADD COLUMN guest_name          text CHECK (guest_name IS NULL OR char_length(guest_name) BETWEEN 1 AND 64),
  ADD COLUMN guest_token_hash    bytea UNIQUE CHECK (guest_token_hash IS NULL OR octet_length(guest_token_hash) = 32),
  ADD COLUMN guest_claim_hash    bytea CHECK (guest_claim_hash IS NULL OR octet_length(guest_claim_hash) = 32),
  ADD COLUMN guest_claimed_at    timestamptz,
  ADD COLUMN guest_claim_address text NOT NULL DEFAULT '',
  ADD COLUMN guest_admitted_at   timestamptz,
  ADD CONSTRAINT connection_shares_guest CHECK (
    (user_id IS NULL) = (guest_name IS NOT NULL)
    AND (guest_name IS NULL) = (guest_token_hash IS NULL)
    AND (guest_claim_hash IS NULL) = (guest_claimed_at IS NULL)
    AND (guest_admitted_at IS NULL OR guest_claimed_at IS NOT NULL)
    AND (guest_name IS NOT NULL OR guest_claimed_at IS NULL));
CREATE INDEX connection_shares_guests ON connection_shares (org_id, connection_id) WHERE user_id IS NULL AND revoked_at IS NULL;
GRANT UPDATE (guest_claim_hash, guest_claimed_at, guest_claim_address, guest_admitted_at) ON connection_shares TO bastionos_app;

-- A guest's join: no user, no console session.
ALTER TABLE connection_share_joins ALTER COLUMN user_id DROP NOT NULL;
ALTER TABLE connection_share_joins ALTER COLUMN session_id DROP NOT NULL;
ALTER TABLE connection_share_joins ADD CONSTRAINT connection_share_joins_user CHECK ((user_id IS NULL) = (session_id IS NULL));
