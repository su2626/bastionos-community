-- 0022: reusable accounts (ADR-0028, docs/features/INVENTORY.md §2):
-- an account defined once (nimda, app) and given to the assets chosen.
--
-- * A template is tenant-scoped like the rest of the inventory, and every
--   reference is a composite (org_id, id) foreign key.
-- * Applying a template creates, on each asset, an ordinary account that
--   remembers its template (accounts.template_id). The gateway still
--   connects with an account of the asset; nothing else changes for
--   policies, connections or audit.
-- * The template may hold a secret, at its own path in OpenBao
--   (orgs/<org>/templates/<id>). An account that follows the template
--   (secret_from_template) records the template's secret_ref, so one
--   change of the template's password reaches every asset at once; an
--   account given its own secret stops following.
-- * A template is deleted only when no account refers to it any more;
--   otherwise it is disabled, which stops it from being applied again.

CREATE TABLE account_templates (
  id                uuid PRIMARY KEY,
  org_id            uuid NOT NULL REFERENCES organizations(id),
  name              text NOT NULL CHECK (name ~ '^[^[:cntrl:]]{1,128}$' AND name = btrim(name)),
  username          text NOT NULL CHECK (username ~ '^[^[:cntrl:][:space:]]{1,128}$'),
  credential_type   text NOT NULL CHECK (credential_type IN ('password', 'ssh_key')),
  privileged        boolean NOT NULL DEFAULT false,
  description       text NOT NULL DEFAULT '' CHECK (length(description) <= 1000),
  secret_ref        text CHECK (secret_ref IS NULL OR length(secret_ref) BETWEEN 1 AND 512),
  secret_updated_at timestamptz,
  CONSTRAINT account_templates_secret_ref_format
    CHECK (secret_ref IS NULL OR secret_ref ~ ('^orgs/' || org_id::text || '/templates/' || id::text || '@[1-9][0-9]{0,9}$')),
  CONSTRAINT account_templates_secret_set_together CHECK ((secret_ref IS NULL) = (secret_updated_at IS NULL)),
  status            text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
  created_at        timestamptz NOT NULL DEFAULT now(),
  updated_at        timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, id)
);
CREATE UNIQUE INDEX account_templates_name ON account_templates (org_id, lower(name));
SELECT bastionos_enable_tenant_rls('account_templates');

ALTER TABLE accounts
  ADD COLUMN template_id uuid,
  ADD COLUMN secret_from_template boolean NOT NULL DEFAULT false,
  ADD CONSTRAINT accounts_template FOREIGN KEY (org_id, template_id) REFERENCES account_templates (org_id, id) ON DELETE RESTRICT,
  ADD CONSTRAINT accounts_follows_template CHECK (NOT secret_from_template OR template_id IS NOT NULL);
-- The secret of an account is at its own path, or at its template's while
-- it follows the template: never at another account's or template's.
ALTER TABLE accounts DROP CONSTRAINT accounts_secret_ref_format;
ALTER TABLE accounts ADD CONSTRAINT accounts_secret_ref_format CHECK (secret_ref IS NULL
  OR (NOT secret_from_template AND secret_ref ~ ('^orgs/' || org_id::text || '/accounts/' || id::text || '@[1-9][0-9]{0,9}$'))
  OR (secret_from_template AND secret_ref ~ ('^orgs/' || org_id::text || '/templates/' || template_id::text || '@[1-9][0-9]{0,9}$')));
CREATE INDEX accounts_template ON accounts (org_id, template_id) WHERE template_id IS NOT NULL;

GRANT SELECT, DELETE ON account_templates TO bastionos_app;
GRANT INSERT (id, org_id, name, username, credential_type, privileged, description) ON account_templates TO bastionos_app;
GRANT UPDATE (name, credential_type, privileged, description, status, secret_ref, secret_updated_at, updated_at) ON account_templates TO bastionos_app;
GRANT INSERT (template_id, secret_from_template) ON accounts TO bastionos_app;
GRANT UPDATE (template_id, secret_from_template) ON accounts TO bastionos_app;
