-- 0113: the names Windows takes, and renamed accounts (ADR-0029, ADR-0030).
--
-- * principal_name is the userPrincipalName of an Active Directory user,
--   folded like a username; dns_domain and netbios_name are the directory's
--   domain, in lower case. All are read by each run.
-- * bastionos_user_by_alias finds the user of name@domain or DOMAIN\name.
--   At sign-in nothing scopes the transaction to an organization yet, so,
--   like bastionos_user_directory, it reads under policies that show only
--   the rows that carry the name given, and returns nothing but the user. A
--   principal name two directories give is nobody's.
-- * A run renames a user their directory renamed. The application still
--   cannot write users.username: bastionos_rename_directory_user does, for a
--   user the directory given owns in the current organization, and only to a
--   free name. It runs with its owner's rights, search_path pinned; tenant
--   tables force row-level security on their owner too.

ALTER TABLE directory_users ADD COLUMN principal_name text CHECK (length(principal_name) BETWEEN 1 AND 512);
GRANT UPDATE (principal_name) ON directory_users TO bastionos_app;
CREATE INDEX directory_users_principal ON directory_users (principal_name) WHERE released_at IS NULL;

ALTER TABLE directories
  ADD COLUMN dns_domain text NOT NULL DEFAULT '' CHECK (length(dns_domain) <= 255),
  ADD COLUMN netbios_name text NOT NULL DEFAULT '' CHECK (length(netbios_name) <= 64);
GRANT UPDATE (dns_domain, netbios_name) ON directories TO bastionos_app;

CREATE FUNCTION bastionos_rename_directory_user(p_directory uuid, p_user uuid, p_name text) RETURNS boolean
  LANGUAGE plpgsql VOLATILE SECURITY DEFINER
  SET search_path = pg_catalog, public
  AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM public.directory_users l
      WHERE l.org_id = NULLIF(current_setting('bastionos.org_id', true), '')::uuid
        AND l.directory_id = p_directory AND l.user_id = p_user AND l.released_at IS NULL)
    OR EXISTS (SELECT 1 FROM public.users WHERE username = p_name) THEN
    RETURN false;
  END IF;
  UPDATE public.users SET username = p_name, updated_at = now() WHERE id = p_user;
  RETURN true;
END
$$;
REVOKE ALL ON FUNCTION bastionos_rename_directory_user(uuid, uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION bastionos_rename_directory_user(uuid, uuid, text) TO bastionos_app;

CREATE POLICY principal_lookup ON directory_users FOR SELECT
  USING (principal_name = NULLIF(current_setting('bastionos.principal_lookup', true), ''));
CREATE POLICY domain_lookup ON directories FOR SELECT
  USING (NULLIF(current_setting('bastionos.domain_lookup', true), '') IN (dns_domain, netbios_name));

CREATE FUNCTION bastionos_user_by_alias(p_principal text, p_name text, p_domain text)
  RETURNS uuid
  LANGUAGE plpgsql SET search_path = pg_catalog, public AS
$$
DECLARE
  found uuid[];
  candidate uuid;
  dir uuid;
  known boolean;
BEGIN
  IF p_principal <> '' THEN
    PERFORM set_config('bastionos.principal_lookup', p_principal, true);
    SELECT array_agg(l.user_id) INTO found FROM directory_users l
      WHERE l.principal_name = p_principal AND l.released_at IS NULL;
    PERFORM set_config('bastionos.principal_lookup', '', true);
    IF cardinality(found) = 1 THEN
      RETURN found[1];
    ELSIF cardinality(found) > 1 THEN
      RETURN NULL;
    END IF;
  END IF;
  -- The implicit name of every account: its short name in its domain.
  SELECT u.id INTO candidate FROM users u WHERE u.username = p_name;
  IF candidate IS NULL OR p_domain = '' THEN
    RETURN NULL;
  END IF;
  SELECT d.directory_id INTO dir FROM bastionos_user_directory(candidate) d;
  PERFORM set_config('bastionos.domain_lookup', p_domain, true);
  SELECT EXISTS (SELECT 1 FROM directories x WHERE x.id = dir AND p_domain IN (x.dns_domain, x.netbios_name)) INTO known;
  PERFORM set_config('bastionos.domain_lookup', '', true);
  IF known THEN
    RETURN candidate;
  END IF;
  RETURN NULL;
END
$$;
