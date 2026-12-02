-- 0082: the installation's organization (ADR-0113).
--
-- Community holds one organization and no way to create one: it is made
-- here, once, for an installation that has none yet. An installation that
-- already has organizations keeps them as they are. Its display name can
-- be changed from the console; its slug, like every slug, cannot.

INSERT INTO organizations (id, slug, display_name)
SELECT gen_random_uuid(), 'main', 'Main'
WHERE NOT EXISTS (SELECT 1 FROM organizations WHERE NOT is_system);
