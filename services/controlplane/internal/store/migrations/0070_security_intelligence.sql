-- 0070: Security Intelligence (ADR-0087).
--
-- The module reads each account's last use: the last connection started
-- with it. This index answers that per account.
CREATE INDEX connections_account ON connections (org_id, account_id, started_at DESC) WHERE started_at IS NOT NULL;
