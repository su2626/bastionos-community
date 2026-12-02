-- 0025: directory synchronization (EP-IAM-04/06, ADR-0029,
-- docs/features/IAM-SSO-AD-SYNC.md): LDAP and Active Directory users and
-- groups brought into an organization.
--
-- * A directory is tenant-scoped. Its bind password lives in OpenBao at
--   orgs/<org>/directories/<id>; the row keeps only the reference.
-- * Plaintext LDAP is refused by construction: ldaps://, or ldap:// with
--   StartTLS.
-- * Users are linked by the directory's immutable identifier (entryUUID,
--   objectGUID), never by name or e-mail. A user belongs to one directory
--   at most (UNIQUE user_id), so two directories cannot fight over it.
-- * Directory groups are linked to BastionOS groups. A link survives the
--   group's disappearance from the directory (present = false), so the
--   group is found again if it comes back.
-- * Each run, dry or real, is recorded with its counts and conflicts.
-- * A directory that has never synchronized can be deleted; otherwise it
--   is disabled, so links and history keep resolving.

CREATE TABLE directories (
  id                    uuid PRIMARY KEY,
  org_id                uuid NOT NULL REFERENCES organizations(id),
  name                  text NOT NULL CHECK (name ~ '^[^[:cntrl:]]{1,128}$' AND name = btrim(name)),
  flavor                text NOT NULL CHECK (flavor IN ('active_directory', 'openldap')),
  url                   text NOT NULL CHECK (length(url) <= 520 AND url ~ '^ldaps?://[^[:space:][:cntrl:]/?#]+$'),
  start_tls             boolean NOT NULL DEFAULT false,
  ca_pem                text NOT NULL DEFAULT '' CHECK (length(ca_pem) <= 65536),
  bind_dn               text NOT NULL CHECK (length(bind_dn) BETWEEN 1 AND 1024),
  bind_secret_ref       text CHECK (bind_secret_ref IS NULL
                          OR bind_secret_ref ~ ('^orgs/' || org_id::text || '/directories/' || id::text || '@[1-9][0-9]{0,9}$')),
  user_base_dn          text NOT NULL CHECK (length(user_base_dn) BETWEEN 1 AND 1024),
  user_filter           text NOT NULL CHECK (length(user_filter) BETWEEN 1 AND 2048),
  group_base_dn         text NOT NULL CHECK (length(group_base_dn) BETWEEN 1 AND 1024),
  group_filter          text NOT NULL CHECK (length(group_filter) BETWEEN 1 AND 2048),
  id_attribute          text NOT NULL CHECK (id_attribute ~ '^[A-Za-z][A-Za-z0-9-]{0,63}$'),
  username_attribute    text NOT NULL CHECK (username_attribute ~ '^[A-Za-z][A-Za-z0-9-]{0,63}$'),
  display_name_attribute text NOT NULL CHECK (display_name_attribute ~ '^[A-Za-z][A-Za-z0-9-]{0,63}$'),
  email_attribute       text NOT NULL CHECK (email_attribute ~ '^[A-Za-z][A-Za-z0-9-]{0,63}$'),
  group_name_attribute  text NOT NULL CHECK (group_name_attribute ~ '^[A-Za-z][A-Za-z0-9-]{0,63}$'),
  member_attribute      text NOT NULL CHECK (member_attribute ~ '^[A-Za-z][A-Za-z0-9-]{0,63}$'),
  create_groups         boolean NOT NULL DEFAULT true,
  sync_interval_minutes integer NOT NULL DEFAULT 60
                          CHECK (sync_interval_minutes = 0 OR sync_interval_minutes BETWEEN 15 AND 1440),
  status                text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
  last_run_at           timestamptz,
  last_success_at       timestamptz,
  last_error            text NOT NULL DEFAULT '' CHECK (length(last_error) <= 500),
  created_at            timestamptz NOT NULL DEFAULT now(),
  updated_at            timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT directories_tls CHECK (url LIKE 'ldaps://%' OR start_tls),
  CONSTRAINT directories_starttls_on_ldap CHECK (NOT (start_tls AND url LIKE 'ldaps://%')),
  UNIQUE (org_id, id)
);
CREATE UNIQUE INDEX directories_name ON directories (org_id, lower(name));
SELECT bastionos_enable_tenant_rls('directories');

CREATE TABLE directory_users (
  org_id           uuid NOT NULL,
  directory_id     uuid NOT NULL,
  external_id      text NOT NULL CHECK (length(external_id) BETWEEN 1 AND 256),
  user_id          uuid NOT NULL REFERENCES users(id),
  dn               text NOT NULL CHECK (length(dn) <= 2048),
  -- The sync disabled the user (gone or disabled in the directory): only
  -- such a user is enabled again when it comes back.
  disabled_by_sync boolean NOT NULL DEFAULT false,
  seen_at          timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (org_id, directory_id, external_id),
  UNIQUE (user_id),
  FOREIGN KEY (org_id, directory_id) REFERENCES directories (org_id, id)
);
SELECT bastionos_enable_tenant_rls('directory_users');

CREATE TABLE directory_groups (
  id           uuid PRIMARY KEY,
  org_id       uuid NOT NULL,
  directory_id uuid NOT NULL,
  external_id  text NOT NULL CHECK (length(external_id) BETWEEN 1 AND 256),
  dn           text NOT NULL CHECK (length(dn) <= 2048),
  name         text NOT NULL CHECK (length(name) <= 256),
  group_id     uuid,
  present      boolean NOT NULL DEFAULT true,
  seen_at      timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, directory_id, external_id),
  FOREIGN KEY (org_id, directory_id) REFERENCES directories (org_id, id),
  FOREIGN KEY (org_id, group_id) REFERENCES groups (org_id, id)
);
-- One directory group per BastionOS group: a group's directory members
-- have one origin.
CREATE UNIQUE INDEX directory_groups_group ON directory_groups (org_id, group_id) WHERE group_id IS NOT NULL;
SELECT bastionos_enable_tenant_rls('directory_groups');

CREATE TABLE directory_syncs (
  id           uuid PRIMARY KEY,
  org_id       uuid NOT NULL,
  directory_id uuid NOT NULL,
  dry_run      boolean NOT NULL,
  trigger      text NOT NULL CHECK (trigger IN ('manual', 'schedule')),
  status       text NOT NULL CHECK (status IN ('ok', 'failed')),
  started_at   timestamptz NOT NULL,
  finished_at  timestamptz NOT NULL,
  counts       jsonb NOT NULL DEFAULT '{}',
  conflicts    jsonb NOT NULL DEFAULT '[]',
  error        text NOT NULL DEFAULT '' CHECK (length(error) <= 500),
  FOREIGN KEY (org_id, directory_id) REFERENCES directories (org_id, id)
);
CREATE INDEX directory_syncs_directory ON directory_syncs (org_id, directory_id, id DESC);
SELECT bastionos_enable_tenant_rls('directory_syncs');

GRANT SELECT, DELETE ON directories TO bastionos_app;
GRANT INSERT (id, org_id, name, flavor, url, start_tls, ca_pem, bind_dn, user_base_dn, user_filter, group_base_dn,
  group_filter, id_attribute, username_attribute, display_name_attribute, email_attribute, group_name_attribute,
  member_attribute, create_groups, sync_interval_minutes) ON directories TO bastionos_app;
GRANT UPDATE (name, url, start_tls, ca_pem, bind_dn, bind_secret_ref, user_base_dn, user_filter, group_base_dn,
  group_filter, id_attribute, username_attribute, display_name_attribute, email_attribute, group_name_attribute,
  member_attribute, create_groups, sync_interval_minutes, status, last_run_at, last_success_at, last_error, updated_at)
  ON directories TO bastionos_app;
GRANT SELECT, INSERT ON directory_users TO bastionos_app;
GRANT UPDATE (dn, disabled_by_sync, seen_at) ON directory_users TO bastionos_app;
GRANT SELECT, INSERT ON directory_groups TO bastionos_app;
GRANT UPDATE (dn, name, group_id, present, seen_at) ON directory_groups TO bastionos_app;
GRANT SELECT, INSERT ON directory_syncs TO bastionos_app;
