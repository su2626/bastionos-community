-- 0114: deleting an asset that has served, with or without its history
-- (ADR-0164).
--
-- An asset that a connection referred to could only be disabled, and kept
-- its place in the license for ever. Deleting now removes the asset and
-- its accounts from the inventory whatever they were used for. What the
-- history shows of them (names, address, platform) moves to
-- deleted_assets and deleted_accounts, which the license does not count.
--
-- * connections, connection_reviews and adhoc_run_targets no longer hold a
--   foreign key to assets and accounts. Triggers keep the same promise: a
--   row is only added for a live asset or account (locked, so that a
--   delete waits for it), and one the history refers to only goes once it
--   is in deleted_assets.
-- * history_assets and history_accounts are what the history joins: the
--   live rows and the deleted ones.
-- * deleted_assets.history says what became of the sessions: 'kept',
--   'erasing' (asked, the control plane is at it) or 'erased'. The
--   application role still deletes no connection, command or recording:
--   it calls bastionos_erase_connections, which only touches the
--   connections of a deleted asset whose erasure was asked.
-- * The audit chain is not touched.

CREATE TABLE deleted_assets (
  org_id        uuid NOT NULL REFERENCES organizations(id),
  id            uuid NOT NULL,
  name          text NOT NULL,
  address       text NOT NULL,
  platform      text NOT NULL,
  history       text NOT NULL CHECK (history IN ('kept', 'erasing', 'erased')),
  deleted_at    timestamptz NOT NULL DEFAULT now(),
  -- Who asked, as the audit names them: the event of the end of an
  -- erasure repeats it.
  deleted_by    jsonb NOT NULL DEFAULT '{}',
  -- An erasure the bucket refused (Object Lock) is tried again then.
  retry_at      timestamptz,
  erased_at     timestamptz,
  -- What the erasure removed so far.
  erased_connections bigint NOT NULL DEFAULT 0,
  erased_recordings  bigint NOT NULL DEFAULT 0,
  erased_commands    bigint NOT NULL DEFAULT 0,
  erased_transfers   bigint NOT NULL DEFAULT 0,
  PRIMARY KEY (org_id, id),
  CHECK ((history = 'erased') = (erased_at IS NOT NULL))
);
CREATE INDEX deleted_assets_erasing ON deleted_assets (org_id, deleted_at) WHERE history = 'erasing';
SELECT bastionos_enable_tenant_rls('deleted_assets');

CREATE TABLE deleted_accounts (
  org_id      uuid NOT NULL,
  id          uuid NOT NULL,
  asset_id    uuid NOT NULL,
  username    text NOT NULL,
  privileged  boolean NOT NULL,
  PRIMARY KEY (org_id, id),
  FOREIGN KEY (org_id, asset_id) REFERENCES deleted_assets (org_id, id)
);
CREATE INDEX deleted_accounts_asset ON deleted_accounts (org_id, asset_id);
SELECT bastionos_enable_tenant_rls('deleted_accounts');

-- The connections an erasure removed, by id only: a gateway that uploads a
-- recording of one of them afterwards has it deleted too. A connection
-- unknown for another reason (a database restored from a backup) keeps its
-- recording.
CREATE TABLE erased_connections (
  org_id      uuid NOT NULL REFERENCES organizations(id),
  id          uuid NOT NULL,
  PRIMARY KEY (org_id, id)
);
SELECT bastionos_enable_tenant_rls('erased_connections');

GRANT SELECT ON deleted_assets, deleted_accounts, erased_connections TO bastionos_app;
GRANT INSERT (org_id, id, name, address, platform, history, deleted_at, deleted_by) ON deleted_assets TO bastionos_app;
GRANT INSERT ON deleted_accounts TO bastionos_app;
GRANT UPDATE (retry_at) ON deleted_assets TO bastionos_app;

CREATE VIEW history_assets WITH (security_invoker = true) AS
  SELECT org_id, id, name, address, platform FROM assets
  UNION ALL
  SELECT org_id, id, name, address, platform FROM deleted_assets;
CREATE VIEW history_accounts WITH (security_invoker = true) AS
  SELECT org_id, id, asset_id, username, privileged FROM accounts
  UNION ALL
  SELECT org_id, id, asset_id, username, privileged FROM deleted_accounts;
GRANT SELECT ON history_assets, history_accounts TO bastionos_app;

-- Counting and erasing go by asset (jump accounts have theirs, 0035).
CREATE INDEX connections_asset ON connections (org_id, asset_id);

ALTER TABLE connections DROP CONSTRAINT connections_org_id_asset_id_fkey;
ALTER TABLE connections DROP CONSTRAINT connections_org_id_account_id_fkey;
ALTER TABLE connections DROP CONSTRAINT connections_org_id_jump_account_id_fkey;
ALTER TABLE connection_reviews DROP CONSTRAINT connection_reviews_org_id_account_id_fkey;
ALTER TABLE adhoc_run_targets DROP CONSTRAINT adhoc_run_targets_org_id_account_id_fkey;

CREATE FUNCTION bastionos_require_live_account(p_org uuid, p_account uuid, p_asset uuid) RETURNS void
  LANGUAGE plpgsql SET search_path = pg_catalog, public
  AS $$
BEGIN
  PERFORM 1 FROM accounts WHERE org_id = p_org AND id = p_account AND (p_asset IS NULL OR asset_id = p_asset) FOR KEY SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'the account does not exist' USING ERRCODE = 'foreign_key_violation';
  END IF;
END
$$;

CREATE FUNCTION connections_live_target() RETURNS trigger
  LANGUAGE plpgsql SET search_path = pg_catalog, public
  AS $$
BEGIN
  PERFORM bastionos_require_live_account(NEW.org_id, NEW.account_id, NEW.asset_id);
  IF NEW.jump_account_id IS NOT NULL THEN
    PERFORM bastionos_require_live_account(NEW.org_id, NEW.jump_account_id, NULL);
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER connections_live_target BEFORE INSERT ON connections
  FOR EACH ROW EXECUTE FUNCTION connections_live_target();

CREATE FUNCTION history_live_account() RETURNS trigger
  LANGUAGE plpgsql SET search_path = pg_catalog, public
  AS $$
BEGIN
  PERFORM bastionos_require_live_account(NEW.org_id, NEW.account_id, NULL);
  RETURN NEW;
END
$$;
CREATE TRIGGER connection_reviews_live_account BEFORE INSERT ON connection_reviews
  FOR EACH ROW EXECUTE FUNCTION history_live_account();
CREATE TRIGGER adhoc_run_targets_live_account BEFORE INSERT ON adhoc_run_targets
  FOR EACH ROW EXECUTE FUNCTION history_live_account();

-- An account goes before its asset: this covers both. One that goes alone
-- leaves the ad hoc runs that named it, as the foreign key's cascade did
-- (SECURITY DEFINER: the application role deletes no line of a run).
CREATE FUNCTION accounts_keep_history() RETURNS trigger
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
  AS $$
BEGIN
  IF EXISTS (SELECT 1 FROM deleted_accounts WHERE org_id = OLD.org_id AND id = OLD.id) THEN
    RETURN OLD;
  END IF;
  IF EXISTS (SELECT 1 FROM connections WHERE org_id = OLD.org_id AND asset_id = OLD.asset_id AND account_id = OLD.id)
    OR EXISTS (SELECT 1 FROM connections WHERE org_id = OLD.org_id AND jump_account_id = OLD.id)
    OR EXISTS (SELECT 1 FROM connection_reviews WHERE org_id = OLD.org_id AND account_id = OLD.id) THEN
    RAISE EXCEPTION 'the history refers to the account' USING ERRCODE = 'foreign_key_violation';
  END IF;
  DELETE FROM adhoc_run_targets WHERE org_id = OLD.org_id AND account_id = OLD.id;
  RETURN OLD;
END
$$;
CREATE TRIGGER accounts_keep_history BEFORE DELETE ON accounts
  FOR EACH ROW EXECUTE FUNCTION accounts_keep_history();

-- Erases connections of a deleted asset whose erasure was asked, with all
-- they hold. The caller deleted the objects of their recordings first.
-- A connection of another asset, or of one whose history is kept, is left
-- alone. It answers how many connections went.
CREATE FUNCTION bastionos_erase_connections(p_org uuid, p_asset uuid, p_connections uuid[]) RETURNS bigint
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
  AS $$
DECLARE
  ids uuid[];
  n_connections bigint;
  n_recordings  bigint;
  n_commands    bigint;
  n_transfers   bigint;
BEGIN
  PERFORM 1 FROM deleted_assets WHERE org_id = p_org AND id = p_asset AND history = 'erasing' FOR UPDATE;
  IF NOT FOUND THEN
    RETURN 0;
  END IF;
  SELECT coalesce(array_agg(id), '{}') INTO ids FROM connections
    WHERE org_id = p_org AND asset_id = p_asset AND id = ANY(p_connections) AND status IN ('closed', 'failed');
  DELETE FROM recording_text t USING recordings r
    WHERE t.org_id = p_org AND r.org_id = p_org AND t.recording_id = r.id AND r.connection_id = ANY(ids);
  DELETE FROM recording_text_state t USING recordings r
    WHERE t.org_id = p_org AND r.org_id = p_org AND t.recording_id = r.id AND r.connection_id = ANY(ids);
  DELETE FROM recordings WHERE org_id = p_org AND connection_id = ANY(ids);
  GET DIAGNOSTICS n_recordings = ROW_COUNT;
  DELETE FROM commands WHERE org_id = p_org AND connection_id = ANY(ids);
  GET DIAGNOSTICS n_commands = ROW_COUNT;
  DELETE FROM command_reviews WHERE org_id = p_org AND connection_id = ANY(ids);
  DELETE FROM file_transfers WHERE org_id = p_org AND connection_id = ANY(ids);
  GET DIAGNOSTICS n_transfers = ROW_COUNT;
  DELETE FROM connection_share_joins WHERE org_id = p_org AND connection_id = ANY(ids);
  DELETE FROM connection_shares WHERE org_id = p_org AND connection_id = ANY(ids);
  DELETE FROM connection_monitors WHERE org_id = p_org AND connection_id = ANY(ids);
  INSERT INTO erased_connections (org_id, id) SELECT p_org, unnest(ids);
  DELETE FROM connections WHERE org_id = p_org AND id = ANY(ids);
  GET DIAGNOSTICS n_connections = ROW_COUNT;
  UPDATE deleted_assets SET erased_connections = erased_connections + n_connections,
      erased_recordings = erased_recordings + n_recordings,
      erased_commands = erased_commands + n_commands, erased_transfers = erased_transfers + n_transfers
    WHERE org_id = p_org AND id = p_asset;
  RETURN n_connections;
END
$$;

-- Ends an erasure once no connection is left: the confirmations asked for
-- its accounts and its lines in ad hoc runs go too, and a run left with
-- no target. False while connections remain, or when it already ended.
CREATE FUNCTION bastionos_finish_erasure(p_org uuid, p_asset uuid) RETURNS boolean
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
  AS $$
DECLARE
  gone_accounts uuid[];
  runs          uuid[];
BEGIN
  PERFORM 1 FROM deleted_assets WHERE org_id = p_org AND id = p_asset AND history = 'erasing' FOR UPDATE;
  IF NOT FOUND OR EXISTS (SELECT 1 FROM connections WHERE org_id = p_org AND asset_id = p_asset) THEN
    RETURN false;
  END IF;
  SELECT coalesce(array_agg(id), '{}') INTO gone_accounts FROM deleted_accounts WHERE org_id = p_org AND asset_id = p_asset;
  DELETE FROM connection_reviews WHERE org_id = p_org AND account_id = ANY(gone_accounts);
  WITH gone AS (DELETE FROM adhoc_run_targets WHERE org_id = p_org AND account_id = ANY(gone_accounts) RETURNING run_id)
    SELECT coalesce(array_agg(DISTINCT run_id), '{}') INTO runs FROM gone;
  DELETE FROM adhoc_runs r WHERE r.org_id = p_org AND r.id = ANY(runs)
    AND NOT EXISTS (SELECT 1 FROM adhoc_run_targets t WHERE t.org_id = p_org AND t.run_id = r.id);
  UPDATE deleted_assets SET history = 'erased', erased_at = now(), retry_at = NULL WHERE org_id = p_org AND id = p_asset;
  RETURN true;
END
$$;

REVOKE ALL ON FUNCTION bastionos_erase_connections(uuid, uuid, uuid[]), bastionos_finish_erasure(uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION bastionos_erase_connections(uuid, uuid, uuid[]), bastionos_finish_erasure(uuid, uuid) TO bastionos_app;

-- Deleting an asset has its own right, assets:delete. The custom roles
-- that could delete one (assets:write, accounts:write, secrets:write) keep
-- being able to, and so do the API tokens. Erasing the history (history:erase) is given to nobody
-- here: org_admin holds it, a custom role has to be given it.
DO $$
DECLARE
  scope text := COALESCE(current_setting('bastionos.org_id', true), '');
  o     uuid;
BEGIN
  FOR o IN SELECT id FROM organizations ORDER BY id LOOP
    PERFORM set_config('bastionos.org_id', o::text, true);
    UPDATE custom_roles SET permissions = permissions || 'assets:delete'::text
      WHERE org_id = o AND permissions @> ARRAY['assets:write', 'accounts:write', 'secrets:write']
        AND NOT 'assets:delete' = ANY(permissions) AND cardinality(permissions) < 64;
  END LOOP;
  PERFORM set_config('bastionos.org_id', scope, true);
END
$$;
UPDATE api_tokens SET permissions = permissions || 'assets:delete'::text
  WHERE permissions @> ARRAY['assets:write', 'accounts:write', 'secrets:write']
    AND NOT 'assets:delete' = ANY(permissions) AND cardinality(permissions) < 128;
