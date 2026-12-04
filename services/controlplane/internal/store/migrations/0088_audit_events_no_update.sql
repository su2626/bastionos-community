-- 0088: an audit event is never updated, not even by the schema owner.
--
-- The application role may only insert and read events (0005); retention
-- (ADR-0063) deletes a whole prefix as the schema owner. Nothing changes a
-- stored event: its envelope is hashed into the chain, and its schema and
-- time columns, which searches and retention select on, must keep saying
-- what the envelope says (verification now checks it). This trigger
-- refuses every UPDATE, whoever runs it, so an edit made through an
-- ordinary owner login fails instead of having to be found later. An
-- owner can still drop or disable the trigger: verification of the chain
-- and its signed checkpoints stays what detects tampering.

CREATE FUNCTION audit_events_no_update() RETURNS trigger
  LANGUAGE plpgsql
  AS $$
BEGIN
  RAISE EXCEPTION 'audit events are append-only: % (seq %) cannot be updated', OLD.id, OLD.seq
    USING ERRCODE = 'insufficient_privilege';
END
$$;
CREATE TRIGGER audit_events_no_update BEFORE UPDATE ON audit_events
  FOR EACH ROW EXECUTE FUNCTION audit_events_no_update();
