# Session watermark

Status: implemented (Community, P3), [ADR-0071](../adr/0071-session-watermark.md).

The console draws, across every session screen of an organization, the
viewer's username, the target and the time (refreshed every minute), tiled
diagonally and faint: web terminals, file browsers, remote desktops, live
views, shared sessions and replays of terminal and desktop recordings. It
takes no click, selection or key, and is hidden from screen readers.

- Setting: `session_watermark` on the organization, on by default;
  `PATCH /orgs/{orgId}` with `org:update` or
  `installation:organizations:write`, audited (`organization.update`, field
  `session_watermark`). In the console: Organizations, the organization's
  page.
- Drawn as inline SVG by the console: the Content-Security-Policy stays
  as strict as it is.
- Not part of recordings: a replay shows the name of whoever replays it.
- A deterrent, not a control: native SSH, SFTP and database clients show
  none, and a browser can hide it.

Tests: `internal/service` `TestSessionWatermarkSetting` (default, members
see it, administrators change it, audited); console
`Watermark.test.tsx`.
