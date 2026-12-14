-- 0094: notice before an access ends (ADR-0127).
--
-- ending_notice_for is the end (valid_until) an access policy was last
-- announced for: the control plane audits bastionos.audit.access.
-- policy_ending/v1 once per end, a week before it. A policy whose end
-- changes is announced again when its new end draws near.

ALTER TABLE access_policies ADD COLUMN ending_notice_for timestamptz;

GRANT UPDATE (ending_notice_for) ON access_policies TO bastionos_app;
