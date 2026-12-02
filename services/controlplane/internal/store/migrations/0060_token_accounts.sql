-- 0060: Kubernetes clusters (ADR-0072): accounts with a bearer token,
-- and the requests of Kubernetes clients as commands.
-- The token and the certificate of the cluster's authority are the
-- account's secret, in OpenBao like any other.
ALTER TABLE accounts DROP CONSTRAINT accounts_credential_type_check;
ALTER TABLE accounts
  ADD CONSTRAINT accounts_credential_type_check CHECK (credential_type IN ('password', 'ssh_key', 'token'));
ALTER TABLE account_templates DROP CONSTRAINT account_templates_credential_type_check;
ALTER TABLE account_templates
  ADD CONSTRAINT account_templates_credential_type_check CHECK (credential_type IN ('password', 'ssh_key', 'token'));
-- Each request of a Kubernetes client is a command of its connection.
ALTER TABLE commands DROP CONSTRAINT commands_source_check;
ALTER TABLE commands
  ADD CONSTRAINT commands_source_check CHECK (source IN ('exec', 'terminal', 'sql', 'redis', 'mongodb', 'kubernetes'));
