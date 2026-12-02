-- 0071: Client certificates to databases (ADR-0090): accounts whose
-- credential is a client certificate OpenBao issues for each connection.
-- Their secret, optional, holds only a password.
ALTER TABLE accounts DROP CONSTRAINT accounts_credential_type_check;
ALTER TABLE accounts
  ADD CONSTRAINT accounts_credential_type_check CHECK (credential_type IN ('password', 'ssh_key', 'token', 'certificate'));
