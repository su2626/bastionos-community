# ADR-0071: Session watermark in the console

- Status: Accepted (2026-11-20)
- Date: 2026-11-20

## Context
P3 asks for watermarking on sessions (JumpServer parity, Community). A
watermark over what a user sees of a target deters photos and screenshots
of the screen, and names who leaked one. BastionOS shows sessions in the
console only: web terminals, file browsers, remote desktops, live views,
shared sessions and replays. Native SSH and database clients draw their
own screens.

## Decision
- **Per organization**, `organizations.session_watermark` (migration 0059),
  **on by default**, changed with `org:update` or
  `installation:organizations:write` through `PATCH /orgs/{orgId}`
  (audited), shown on the installation's organization page.
- **What.** The viewer's username (the person looking, also for a live
  view, a shared session or a replay), the target (`account@asset`, or the
  replay's label) and the time, refreshed every minute, tiled diagonally,
  faint, over the whole screen; it takes no click, no selection, no key.
- **How.** A React component draws it as inline SVG (a pattern of text):
  the console's Content-Security-Policy allows no injected styles and no
  `data:` images, and SVG needs neither.
- **Not in the recording.** Recordings keep what the target sent; the
  watermark is drawn again at replay with the name of whoever replays it.

## Consequences
- It is a deterrent, not a control: it is drawn by the browser, which the
  user controls. Recording, command records and audit stay the controls.
- Native SSH, SFTP and database clients show no watermark.
- An organization that turns it off is audited doing so.
