-- 0118: a directory must not shadow another organization's sign-in (ADR-0030).
--
-- A name@domain (userPrincipalName) or DOMAIN\name is resolved across every
-- organization at sign-in, so a directory in one organization could claim the
-- name of a user of another organization and, when that user signs in,
-- capture the password (the sign-in is bound to the attacker's directory).
-- dns_domain and netbios_name come from the directory itself, so either side
-- of a name can be forged: an attacker may register the victim's
-- userPrincipalName, or declare the victim's domain and create a short user.
--
-- bastionos_user_by_alias gathers every claim on the typed name -- the literal
-- username (username_attribute = mail or userPrincipalName), the
-- userPrincipalName, and the short name whose own directory owns the domain --
-- and resolves only when all of them point to ONE organization. A name
-- claimed by two organizations is nobody's: neither can be trusted over the
-- other, so the password is bound to no directory. A local account written
-- exactly still comes first and carries no cross-organization risk. A domain
-- nobody else owns still resolves a unique principal, so an alternative
-- userPrincipalName suffix (UPN domain <> dns_domain) keeps working.

DROP FUNCTION IF EXISTS bastionos_domain_owned_elsewhere(text, uuid);

CREATE OR REPLACE FUNCTION bastionos_user_by_alias(p_principal text, p_name text, p_domain text)
  RETURNS uuid
  LANGUAGE plpgsql SET search_path = pg_catalog, public AS
$$
DECLARE
  lit_user uuid;
  lit_org uuid;
  lit_is_dir boolean := false;
  found uuid[];
  orgs uuid[];
  prin_user uuid;
  prin_org uuid;
  cand_user uuid;
  cand_org uuid;
  cand_dir uuid;
  known boolean;
  winner uuid;
  winner_org uuid;
  have boolean := false;
BEGIN
  -- Claim A: a literal username equal to name@domain (username_attribute is
  -- mail or userPrincipalName). A local account (no directory) written exactly
  -- wins outright: it is not bound to any directory, so it cannot be captured.
  IF p_principal <> '' THEN
    SELECT u.id INTO lit_user FROM users u WHERE u.username = p_principal;
    IF lit_user IS NOT NULL THEN
      SELECT d.org_id INTO lit_org FROM bastionos_user_directory(lit_user) d;
      IF lit_org IS NULL THEN
        RETURN lit_user;
      END IF;
      lit_is_dir := true;
    END IF;
  END IF;

  -- Claim B: the userPrincipalName. A principal two directories give is
  -- nobody's.
  IF p_principal <> '' THEN
    PERFORM set_config('bastionos.principal_lookup', p_principal, true);
    SELECT array_agg(l.user_id), array_agg(l.org_id) INTO found, orgs FROM directory_users l
      WHERE l.principal_name = p_principal AND l.released_at IS NULL;
    PERFORM set_config('bastionos.principal_lookup', '', true);
    IF cardinality(found) > 1 THEN
      RETURN NULL;
    ELSIF cardinality(found) = 1 THEN
      prin_user := found[1];
      prin_org := orgs[1];
    END IF;
  END IF;

  -- Claim C: the short name in its domain -- a directory user whose own
  -- directory owns the domain. usernames are unique, so there is at most one.
  IF p_name <> '' AND p_domain <> '' THEN
    SELECT u.id INTO cand_user FROM users u WHERE u.username = p_name;
    IF cand_user IS NOT NULL THEN
      SELECT d.directory_id, d.org_id INTO cand_dir, cand_org FROM bastionos_user_directory(cand_user) d;
      IF cand_dir IS NULL THEN
        cand_user := NULL; -- a local user is not a claim on a domain
      ELSE
        PERFORM set_config('bastionos.domain_lookup', p_domain, true);
        SELECT EXISTS (SELECT 1 FROM directories x WHERE x.id = cand_dir AND p_domain IN (x.dns_domain, x.netbios_name)) INTO known;
        PERFORM set_config('bastionos.domain_lookup', '', true);
        IF NOT known THEN
          cand_user := NULL;
        END IF;
      END IF;
    END IF;
  END IF;

  -- Resolve only when every directory claim points to the same organization.
  -- Two organizations claiming the name leaves it nobody's.
  IF lit_is_dir THEN
    winner := lit_user; winner_org := lit_org; have := true;
  END IF;
  IF prin_user IS NOT NULL THEN
    IF have AND prin_org <> winner_org THEN
      RETURN NULL;
    END IF;
    -- A literal username written as typed comes first (ADR-0030).
    IF NOT have THEN
      winner := prin_user; winner_org := prin_org; have := true;
    END IF;
  END IF;
  IF cand_user IS NOT NULL THEN
    IF have AND cand_org <> winner_org THEN
      RETURN NULL;
    END IF;
    IF NOT have THEN
      winner := cand_user; winner_org := cand_org;
    END IF;
  END IF;
  RETURN winner;
END
$$;
