-- 0038: roles by function (ADR-0044). Three built-in roles join org_admin
-- and org_auditor; their permissions stay in code (package authz), the
-- database only constrains the names.

ALTER TABLE role_bindings DROP CONSTRAINT role_bindings_role_check;
ALTER TABLE role_bindings ADD CONSTRAINT role_bindings_role_check
  CHECK (role IN ('org_admin', 'org_auditor', 'org_operator', 'org_access_manager', 'org_supervisor'));
