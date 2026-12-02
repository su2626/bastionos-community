-- 0063: module grants (ADR-0075). A premium module (Access Workflow) turns
-- an approved request into an access policy that it manages: an allow for
-- one user on one account, until a required end. managed_by names the
-- module, reference its request. Such a policy is never changed, only
-- deleted, which revokes it.
ALTER TABLE access_policies
  ADD COLUMN managed_by text CHECK (managed_by ~ '^[a-z][a-z0-9-]{0,39}$'),
  ADD COLUMN reference text CHECK (reference ~ '^[^[:cntrl:]]{1,200}$');
ALTER TABLE access_policies ADD CONSTRAINT access_policies_managed CHECK (
  managed_by IS NULL OR (effect = 'allow' AND valid_until IS NOT NULL AND reference IS NOT NULL));
CREATE INDEX access_policies_managed_end ON access_policies (managed_by, valid_until) WHERE managed_by IS NOT NULL;
GRANT INSERT (managed_by, reference) ON access_policies TO bastionos_app;
