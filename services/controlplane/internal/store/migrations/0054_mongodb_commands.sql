-- 0054: commands of MongoDB clients (ADR-0064), recorded by the database
-- gateway with their own source.
ALTER TABLE commands DROP CONSTRAINT commands_source_check;
ALTER TABLE commands ADD CONSTRAINT commands_source_check CHECK (source IN ('exec', 'terminal', 'sql', 'redis', 'mongodb'));
