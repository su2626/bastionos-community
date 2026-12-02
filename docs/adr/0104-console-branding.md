# ADR-0104: The console in the customer's colours (Enterprise Basic)

- Status: Accepted (2026-11-25)
- Date: 2026-11-25
- Builds on: [ADR-0015](0015-frontend-stack.md) (themes), [ADR-0098](0098-community-core-and-enterprise-build.md)
  (editions, extension points, behaviour at expiry)

## Context

The product owner put interface customization in Enterprise Basic
(2026-11-24, confirmed 2026-11-25). Customers want their name, logo and
colour on the console, a message on the sign-in page and a banner such as
"PRODUCTION". The console has two layouts (console and classic, the latter
light or dark) and seven themes whose contrast was tuned by hand; a
customer's colour must not undo that.

## Decision

1. **What can be changed**, installation-wide: the product's name (40
   characters), a logo for light backgrounds and one for dark ones, the
   favicon, an accent colour, the sign-in page's message, and a banner
   (text and level: information, warning, critical) over every page and
   on the sign-in page. Nothing else: the layouts, the fonts and the
   terminal themes stay BastionOS's.
2. **An Enterprise Basic feature**, `branding`. `PUT /installation/branding`
   is marked `x-bastionos-edition-feature: branding` and needs
   `installation:branding:write` (installation administrators). `DELETE`
   resets and is allowed whatever the license, as disabling is.
   `GET /branding` is public: the sign-in page shows it before anyone
   signs in; it carries no author.
3. **Extension point.** The core holds the contract, the validation, the
   audit schema and the console code that applies a branding; the
   Enterprise build holds where it is kept (`branding.Store`, set on
   `api.Server.Branding`, table in a migration of the premium repository).
   The Community build has no store: GET answers BastionOS's own, PUT
   answers `EDITION_REQUIRED` whatever the license.
4. **At expiry** (ADR-0098 §2): the branding stays shown as it is (what
   exists is never cut), cannot be changed, and can be reset. Going back to
   the Community images drops it, since no code keeps it there.
5. **Contrast is derived, never taken as given.** The console computes, per
   theme, the shade of the accent closest to it whose text reads at WCAG AA
   (4.5:1) on every surface of the theme, the text colour on it (status
   bar, selections, main buttons), and in the classic layout the exact
   colour on the top bar and main buttons with a black or white text that
   reads at 4.5:1, marks at 3:1 and selection tints that keep text at 7:1.
   The high-contrast theme keeps its own colours. The branding page shows
   each theme's shade and ratios. Tests run twelve accents through the six
   themes.
6. **Applied without weakening the Content-Security-Policy**: tokens are
   set as custom properties on `<html>` through the CSSOM (no `<style>`
   element), images are `data:` URIs shown as `<img>` (`img-src data:` is
   already allowed). Accepted images: PNG, JPEG, WebP, SVG (refused if it
   holds a script, an event handler, foreign content, `<use>` or a
   reference outside the file), ICO for the favicon; 192 KiB per logo and
   64 KiB for the favicon. Audit
   `bastionos.audit.installation.branding_changed/v1` records the texts and
   the colour from and to, and the images by digest.
7. A warning that must stay a warning (the license banner, the warning
   level of the branding banner) uses a fixed `--caution` colour, not the
   accent. With a logo, the bars show it alone (the name stays for screen
   readers): a logo carries its own wordmark.

## Consequences

- The edition feature list gains `branding` (Basic and above).
- A customer who wants the console in the colours of each organization
  is not served: the branding is the installation's. Asked for, it would be
  a Standard feature with multi-org.
