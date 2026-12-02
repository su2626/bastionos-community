-- 0059: session watermark (ADR-0071, docs/features/SESSION-WATERMARK.md).
-- Per organization, on by default: the console draws the viewer's name and
-- the time over the terminals, file browsers, desktops, live views and
-- replays of the organization's sessions.
ALTER TABLE organizations ADD COLUMN session_watermark boolean NOT NULL DEFAULT true;
GRANT UPDATE (session_watermark) ON organizations TO bastionos_app;
