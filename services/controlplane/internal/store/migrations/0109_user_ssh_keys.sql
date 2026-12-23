-- 0109: SSH keys of users (EP-SSH-01, ADR-0161).
--
-- A user registers the public half of an SSH key in their settings, and then
-- signs in to the SSH gateway with it instead of their password. Only the
-- public key is ever given to BastionOS: a key made by the console is made in
-- the browser, which keeps nothing of it.
--
-- Like security keys, SSH keys are global to the installation and belong to
-- their user. A removed key is deleted: the audit trail keeps its
-- fingerprint. The same key may be registered by two users (the user name
-- given to ssh tells them apart), and once by each.

CREATE TABLE user_ssh_keys (
  id                uuid PRIMARY KEY,
  user_id           uuid NOT NULL REFERENCES users(id),
  name              text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 64),
  public_key        text NOT NULL CHECK (length(public_key) BETWEEN 32 AND 8192),
  fingerprint       text NOT NULL CHECK (fingerprint ~ '^SHA256:[A-Za-z0-9+/]{43}$'),
  created_at        timestamptz NOT NULL,
  created_address   text CHECK (length(created_address) <= 64),
  last_used_at      timestamptz,
  last_used_address text CHECK (length(last_used_address) <= 64),
  UNIQUE (user_id, fingerprint)
);

GRANT SELECT, DELETE ON user_ssh_keys TO bastionos_app;
GRANT INSERT (id, user_id, name, public_key, fingerprint, created_at, created_address) ON user_ssh_keys TO bastionos_app;
GRANT UPDATE (last_used_at, last_used_address) ON user_ssh_keys TO bastionos_app;

-- The provider's say on a user of single sign-on who signs in with an SSH
-- key: whether their provider (and its organization) is active, and when
-- they last signed in through it. No row for any other user.
CREATE FUNCTION bastionos_user_sso_login(p_user uuid)
  RETURNS TABLE (active boolean, last_login_at timestamptz)
  LANGUAGE plpgsql SET search_path = pg_catalog, public AS
$$
DECLARE
  provider uuid;
  last     timestamptz;
BEGIN
  PERFORM set_config('bastionos.member_lookup', p_user::text, true);
  SELECT i.provider_id, i.last_login_at INTO provider, last FROM sso_identities i WHERE i.user_id = p_user;
  PERFORM set_config('bastionos.member_lookup', '', true);
  IF provider IS NOT NULL THEN
    RETURN QUERY SELECT COALESCE((SELECT p.active FROM bastionos_sso_provider(provider) p), false), last;
  END IF;
END
$$;
