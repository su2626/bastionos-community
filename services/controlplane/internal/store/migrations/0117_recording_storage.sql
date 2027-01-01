-- 0117: the storage of session recordings, chosen in the console
-- (ADR-0166).
--
-- By default recordings go to the installation's own storage (BASTION_S3_*,
-- ADR-0010, ADR-0163). An administrator may choose an S3 bucket in the
-- console instead: the gateways ask the control plane where to store each
-- recording, and each recording says where it is (storage_id, NULL for the
-- installation's own storage). A bucket used before stays listed, so what
-- it still holds is read, moved and deleted there.

CREATE TABLE recording_storages (
  id                 uuid PRIMARY KEY,
  endpoint           text NOT NULL CHECK (length(endpoint) <= 512 AND (endpoint = '' OR endpoint LIKE 'https://%')),
  region             text NOT NULL CHECK (length(region) BETWEEN 1 AND 64),
  bucket             text NOT NULL CHECK (length(bucket) BETWEEN 3 AND 63),
  prefix             text NOT NULL DEFAULT '' CHECK (length(prefix) <= 256),
  path_style         boolean NOT NULL DEFAULT true,
  ca_pem             text NOT NULL DEFAULT '' CHECK (length(ca_pem) <= 65536),
  access_key         text NOT NULL CHECK (length(access_key) BETWEEN 1 AND 256),
  secret_ciphertext  text NOT NULL CHECK (secret_ciphertext <> ''),
  -- False when the bucket refused to delete the object of the last test:
  -- retention cannot purge what it holds.
  can_delete         boolean NOT NULL DEFAULT true,
  -- Grows with each change: the stores the services keep open follow it.
  revision           bigint NOT NULL DEFAULT 1,
  created_at         timestamptz NOT NULL DEFAULT now(),
  UNIQUE (endpoint, bucket, prefix)
);
GRANT SELECT, INSERT ON recording_storages TO bastionos_app;
GRANT UPDATE (region, path_style, ca_pem, access_key, secret_ciphertext, can_delete, revision) ON recording_storages TO bastionos_app;

CREATE TABLE recording_storage_settings (
  id             boolean PRIMARY KEY DEFAULT true CHECK (id),
  -- Where new recordings go; NULL: the installation's own storage.
  active         uuid REFERENCES recording_storages(id),
  updated_by     uuid REFERENCES users(id),
  updated_at     timestamptz,
  -- Moving the recordings kept elsewhere to the active storage.
  move_state     text NOT NULL DEFAULT 'idle' CHECK (move_state IN ('idle', 'running', 'done', 'stopped', 'failed')),
  move_by        uuid REFERENCES users(id),
  move_started   timestamptz,
  move_ended     timestamptz,
  moved          bigint NOT NULL DEFAULT 0,
  move_failed    bigint NOT NULL DEFAULT 0,
  move_error     text NOT NULL DEFAULT '' CHECK (length(move_error) <= 500),
  -- One control plane moves at a time (several run in HA).
  lease_owner    text CHECK (length(lease_owner) <= 128),
  lease_until    timestamptz
);
INSERT INTO recording_storage_settings (id) VALUES (true);
GRANT SELECT ON recording_storage_settings TO bastionos_app;
GRANT UPDATE (active, updated_by, updated_at, move_state, move_by, move_started, move_ended, moved, move_failed, move_error,
  lease_owner, lease_until) ON recording_storage_settings TO bastionos_app;

ALTER TABLE recordings
  ADD COLUMN storage_id uuid REFERENCES recording_storages(id),
  -- A moved recording whose former copy is not deleted yet, and where that
  -- copy is (NULL: the installation's own storage).
  ADD COLUMN copy_left boolean NOT NULL DEFAULT false,
  ADD COLUMN copy_left_in uuid REFERENCES recording_storages(id),
  -- Set by retention, which cannot open the bucket's secret: the control
  -- plane then deletes the object and marks the recording purged.
  ADD COLUMN purge_requested_at timestamptz,
  ADD CONSTRAINT recordings_copy_left CHECK (copy_left OR copy_left_in IS NULL),
  ADD CONSTRAINT recordings_copy_elsewhere CHECK (NOT copy_left OR copy_left_in IS DISTINCT FROM storage_id);
CREATE INDEX recordings_copy_left_idx ON recordings (org_id, id) WHERE copy_left;
CREATE INDEX recordings_purge_requested_idx ON recordings (org_id, id) WHERE purge_requested_at IS NOT NULL AND status <> 'purged';

-- The application role cannot change recordings. These functions let it
-- record what it did with their objects, and nothing else.

-- A stored recording was copied from p_from to p_to. p_same: both names
-- lead to the same bucket, nothing was copied and no copy is left. False
-- when the recording is no longer there, or left a copy in a third place.
-- The connection is locked first: an erasure (0114) that listed the objects
-- of a connection sees no recording leave for another storage.
CREATE FUNCTION bastionos_recording_moved(p_org uuid, p_id uuid, p_from uuid, p_to uuid, p_same boolean) RETURNS boolean
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
  AS $$
BEGIN
  PERFORM 1 FROM connections WHERE org_id = p_org
    AND id = (SELECT connection_id FROM recordings WHERE org_id = p_org AND id = p_id) FOR SHARE;
  UPDATE recordings SET storage_id = p_to, copy_left = NOT p_same,
      copy_left_in = CASE WHEN p_same THEN NULL ELSE p_from END
    WHERE org_id = p_org AND id = p_id AND status = 'stored'
      AND storage_id IS NOT DISTINCT FROM p_from AND p_from IS DISTINCT FROM p_to
      AND (NOT copy_left OR (NOT p_same AND copy_left_in IS NOT DISTINCT FROM p_to));
  RETURN FOUND;
END
$$;

-- The former copy of a moved recording, in p_in, is deleted.
CREATE FUNCTION bastionos_recording_copy_gone(p_org uuid, p_id uuid, p_in uuid) RETURNS boolean
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
  AS $$
BEGIN
  UPDATE recordings SET copy_left = false, copy_left_in = NULL
    WHERE org_id = p_org AND id = p_id AND copy_left AND copy_left_in IS NOT DISTINCT FROM p_in;
  RETURN FOUND;
END
$$;

-- The objects of recordings whose purge retention asked for are deleted;
-- p_in is where each was. Their text goes with them (ADR-0122). A
-- recording nobody asked to purge, or moved since, is left alone.
CREATE FUNCTION bastionos_recordings_purged(p_org uuid, p_ids uuid[], p_in uuid[]) RETURNS TABLE (purged bigint, bytes bigint)
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
  AS $$
DECLARE
  ids uuid[];
BEGIN
  WITH gone AS (
    UPDATE recordings r SET status = 'purged', purged_at = now(), copy_left = false, copy_left_in = NULL
      FROM unnest(p_ids, p_in) AS x(id, place)
      WHERE r.org_id = p_org AND r.id = x.id AND r.storage_id IS NOT DISTINCT FROM x.place
        AND r.purge_requested_at IS NOT NULL AND r.status <> 'purged'
      RETURNING r.id, r.size_bytes)
    SELECT coalesce(array_agg(gone.id), '{}'), count(*), coalesce(sum(gone.size_bytes), 0)::bigint
      INTO ids, purged, bytes FROM gone;
  DELETE FROM recording_text WHERE org_id = p_org AND recording_id = ANY(ids);
  RETURN NEXT;
END
$$;

REVOKE ALL ON FUNCTION bastionos_recording_moved(uuid, uuid, uuid, uuid, boolean), bastionos_recording_copy_gone(uuid, uuid, uuid),
  bastionos_recordings_purged(uuid, uuid[], uuid[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION bastionos_recording_moved(uuid, uuid, uuid, uuid, boolean), bastionos_recording_copy_gone(uuid, uuid, uuid),
  bastionos_recordings_purged(uuid, uuid[], uuid[]) TO bastionos_app;
