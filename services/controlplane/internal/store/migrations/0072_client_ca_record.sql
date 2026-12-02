-- 0072: The client certificate authority of each database asset as last
-- audited (ADR-0091): the fingerprint of the authority the audit log last
-- recorded as created, NULL when none or when it was recorded as removed.
-- The authority itself lives in OpenBao; an OpenBao change whose audit
-- record was lost (a failed commit after OpenBao answered) is found and
-- recorded on the next set up or removal, by comparing the two.
ALTER TABLE assets ADD COLUMN client_ca_sha256 text
  CHECK (client_ca_sha256 ~ '^[0-9a-f]{64}$');
GRANT UPDATE (client_ca_sha256) ON assets TO bastionos_app;
