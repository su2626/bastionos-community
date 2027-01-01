-- 0115: the history of an asset that still exists is never erased, whatever
-- deleted_assets says (ADR-0164). Same functions as in 0114 with one more
-- condition; their owner and their grants stay.

CREATE OR REPLACE FUNCTION bastionos_erase_connections(p_org uuid, p_asset uuid, p_connections uuid[]) RETURNS bigint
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
  IF NOT FOUND OR EXISTS (SELECT 1 FROM assets WHERE org_id = p_org AND id = p_asset) THEN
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

CREATE OR REPLACE FUNCTION bastionos_finish_erasure(p_org uuid, p_asset uuid) RETURNS boolean
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
  AS $$
DECLARE
  gone_accounts uuid[];
  runs          uuid[];
BEGIN
  PERFORM 1 FROM deleted_assets WHERE org_id = p_org AND id = p_asset AND history = 'erasing' FOR UPDATE;
  IF NOT FOUND OR EXISTS (SELECT 1 FROM assets WHERE org_id = p_org AND id = p_asset)
    OR EXISTS (SELECT 1 FROM connections WHERE org_id = p_org AND asset_id = p_asset) THEN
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
