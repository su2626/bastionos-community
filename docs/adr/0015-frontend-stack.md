# ADR-0015: Frontend stack

- Status: Accepted (2026-11-17)
- Date: 2026-11-17

## Decision
- React 19 + TypeScript (strict) built with **Vite**; served as static files by
  an unprivileged NGINX image (`nginxinc/nginx-unprivileged`, BSD-2) with a
  strict Content Security Policy.
- Routing: React Router. Server state: TanStack Query. Forms and validation:
  to choose in P1 (React Hook Form + Zod are the candidates). Terminal:
  **xterm.js** (MIT). API client generated from OpenAPI.
- Tests: Vitest + Testing Library for units; Playwright for E2E.
- Lint: ESLint (typescript-eslint, react-hooks); formatting: Prettier.
- No CSS framework in P0; a component library decision (accessible, MIT)
  comes with the first real screens in P1.
- Themes (product owner, 2026-11-17): every colour goes through CSS theme
  tokens, never literal values in components, so users can pick a theme
  for the interface (amber on black is one among several) and, separately,
  a colour theme for the web terminal (as in PuTTY). The choices are stored
  per user by the control plane, not only in the browser.
- Authentication: HTTP-only, `Secure`, `SameSite=Strict` session cookie set
  by the control plane; CSRF token for state-changing requests; no tokens in
  `localStorage`.

- Implemented (2026-11-17, docs/features/WEB-CONSOLE.md): React Router 7,
  TanStack Query 5, IBM Plex Mono self-hosted; five interface themes and
  eleven terminal themes stored in `user_preferences`. No component
  library: the console's own CSS (rules, tables, text buttons) is small
  enough, and keeps the validated look.
- Two layouts (product owner, 2026-11-18): besides the console layout
  ("Mix 1"), a classic layout (top bar, grouped side menu, breadcrumb,
  IBM Plex Mono and the console's identity since 2026-12-21; Barlow
  until then, IBM Plex Sans until 2026-11-24 and Inter until 2026-11-19;
  the console's amber colours, dark or light, since 2026-11-24) for customers who expect a conventional bastion
  console. It is chosen with the interface theme (`classic`,
  `classic-dark`) rather than a separate preference, so it needs no schema
  change; the pages are shared and only the frame and a stylesheet differ.
- One look (product owner, 2026-12-30; replaces the two layouts above): the
  console was "too much". The two layouts are merged into one, dark or
  light, with a neutral top bar, a menu of 22 entries whose related pages
  are tabs, symbols for recurring actions and amber kept for what matters.
  One frame and one stylesheet to maintain. The preference keeps its values
  and its format: `amber` is dark, `paper` is light, the earlier names read
  as the closer of the two, so there is no migration.

## Alternatives considered
- Next.js: server rendering is unnecessary for an authenticated admin SPA
  and adds a Node runtime in production.
- Angular / Vue: the charter names React.

## Consequences
The UI image contains no Node runtime, only static assets.
