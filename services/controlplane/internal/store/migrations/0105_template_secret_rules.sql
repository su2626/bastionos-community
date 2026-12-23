-- 0105: what a reusable account does with its secret (ADR-0154,
-- docs/features/INVENTORY.md §2).
--
-- * secret_strategy: 'shared' (ADR-0028), the accounts made from the
--   template use its secret; 'per_asset', each account made from it gets a
--   secret of its own, generated and set on the asset by an account push
--   (ADR-0086) through a privileged account of the asset, queued when the
--   template is applied. A per-asset template holds no secret.
-- * password_length, password_symbols, password_exclude: how the
--   passwords generated for the accounts made from the template are drawn,
--   by its pushes and by every later rotation of those accounts (16 to 64
--   characters; the symbols left out, from the generator's ten).
-- * push_via: the username of the privileged account a push goes through
--   on each asset; empty, the asset's privileged account (root first).
-- * account_rotations.module 'account-templates': a push queued when a
--   template was applied, by the administrator who applied it; the
--   reference is the template.

ALTER TABLE account_templates
  ADD COLUMN secret_strategy  text NOT NULL DEFAULT 'shared' CHECK (secret_strategy IN ('shared', 'per_asset')),
  ADD COLUMN password_length  integer CHECK (password_length BETWEEN 16 AND 64),
  ADD COLUMN password_symbols boolean NOT NULL DEFAULT true,
  ADD COLUMN password_exclude text NOT NULL DEFAULT '' CHECK (password_exclude ~ '^[!#%+.:=@_-]{0,10}$'),
  ADD COLUMN push_via         text NOT NULL DEFAULT '' CHECK (push_via ~ '^[^[:cntrl:][:space:]]{0,128}$'),
  ADD CONSTRAINT account_templates_per_asset_no_secret CHECK (secret_strategy = 'shared' OR secret_ref IS NULL),
  ADD CONSTRAINT account_templates_per_asset_types CHECK (secret_strategy = 'shared' OR credential_type IN ('password', 'ssh_key'));

GRANT INSERT (secret_strategy, password_length, password_symbols, password_exclude, push_via) ON account_templates TO bastionos_app;
GRANT UPDATE (secret_strategy, password_length, password_symbols, password_exclude, push_via) ON account_templates TO bastionos_app;

ALTER TABLE account_rotations DROP CONSTRAINT account_rotations_module_check;
ALTER TABLE account_rotations ADD CONSTRAINT account_rotations_module_check
  CHECK (module IN ('secrets-autopilot', 'service-accounts', 'account-templates'));
