-- 0023: tags on assets (requested by the product owner, 2026-11-18).
--
-- Free labels such as "prod", "linux" or "team=payments", to find assets
-- across the node tree. At most 20 per asset, each 1 to 64 characters of
-- lower-case letters, digits and . _ - : / =, starting with a letter or a
-- digit. Stored sorted and without duplicates by the control plane.
-- Expand-only: a previous control plane never writes the column and gets
-- its default.

CREATE FUNCTION bastionos_valid_tags(tags text[]) RETURNS boolean
LANGUAGE sql IMMUTABLE PARALLEL SAFE
AS $$
  SELECT coalesce(array_length(tags, 1), 0) <= 20
     AND NOT EXISTS (SELECT 1 FROM unnest(tags) t WHERE t IS NULL OR t !~ '^[a-z0-9][a-z0-9._:/=-]{0,63}$')
$$;

ALTER TABLE assets ADD COLUMN tags text[] NOT NULL DEFAULT '{}' CHECK (bastionos_valid_tags(tags));
CREATE INDEX assets_tags ON assets USING gin (tags);
GRANT INSERT (tags), UPDATE (tags) ON assets TO bastionos_app;
