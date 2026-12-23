# Web console (ADR-0015)

Status: first screens implemented: sign-in, user portal, admin dashboard,
assets, asset details with accounts and their secrets, audit trail,
appearance settings.

## 1. Design

The console follows the "Mix 1 · console instrumentée" mockup validated by
the product owner: everything in IBM Plex Mono (self-hosted from
`@fontsource/ibm-plex-mono`, OFL; no font CDN on premises), an accent
colour used for the status line, selections and primary actions,
counters ("gauges") and character meters, rules instead of cards, and
keyboard shortcuts shown at the bottom of each screen.

- **Status line**: product, current organization (a selector when the
  caller can see several), user, clock, sign-out.
- **Rail**: the navigation of §1.1 as three-letter codes. Nothing is
  shown that does not work yet: replays are reached from a session.
- **User portal**: greeting, quick connect (`account@asset`, opens the web
  terminal, §8), organizations, session. It uses the same frame as the
  other screens (status line and rail).

### 1.1 Navigation by spaces

Product owner, 2026-11-19: the menu was poorly organised; it must fold
away, and may borrow the split into views of common bastion consoles
(organization only, not their look). The menu is split into **spaces**,
each with its own sections, and a selector goes from one to the other:

| Space | Code | Sections and pages |
| --- | --- | --- |
| Espace de travail / Workspace | `TRV` | *Se connecter*: my access (`/`), web terminal (new tab), databases; *Outils*: ad hoc commands, shared sessions |
| Console | `CON` | dashboard; *Ressources*: assets, accounts; *Identités*: users, groups, directories, identity providers; *Contrôle d'accès*: access and command policies; *Système*: licence |
| Audit | `AUD` | *Activité*: sessions, audit log |

Settings and the fold switch sit at the foot of every space. There is no
PAM space yet: it would only hold the accounts page; it can come with
rotation and discovery (P4).

One model (`web/src/lib/nav.ts`) feeds both layouts, the classic
breadcrumb and the keys. In the console layout the selector is a row of
space codes on top of the rail (the open one in reverse video); in the
classic layout it is a button on top of the side menu that lists the
spaces with a short description and their key.

Acceptance criteria:

- A page, entry or space shows only when the caller may open it: without
  `assets:read` (or the installation equivalent) only the workspace shows,
  without a selector; the audit space needs `sessions:read` or
  `audit:read`. Routes keep their own guards; the server checks every
  request.
- The open space follows the page (`/admin/sessions…` and `/admin/audit`
  are Audit, other `/admin…` pages Console, the rest Workspace). Settings
  belong to every space: the last space opened stays.
- Choosing a space opens its first page (never the terminal tab).
- Folded, the console rail keeps the codes and the classic menu its
  icons; each entry keeps its name as accessible name and tooltip.
- The last space and the folded state are remembered per user, in the
  browser (`localStorage`, key `bastionos.nav.<user id>`); without storage
  the menu opens unfolded on the workspace. They carry no security
  meaning and are not sent to the server.
- Keys: `g 1`…`g 3` open a space, `g m` folds or unfolds the menu. Single
  keys stay with the pages (`[`/`]` page the asset list).
- The classic breadcrumb reads space / section / page, with a detail page
  under its list (*Console / Ressources / Assets / Fiche*).

Screens show only real data from the API. The dashboard counts come from
`GET /orgs/{orgId}/inventory/summary`; the platform breakdown is computed
from the first 500 active assets and says so when there are more.

## 2. Themes and preferences

Seven interface themes (`amber` default, `slate`, `phosphor`, `paper`,
`high-contrast`, `classic`, `classic-dark`) and eleven web terminal themes (`bastion` default,
`amber-phosphor`, `green-phosphor`, `solarized-dark`, `solarized-light`,
`gruvbox`, `nord`, `dracula`, `tomorrow-night`, `paper`, `high-contrast`),
plus the language (`auto` follows the browser, `fr`, `en`). Each terminal
theme has a full ANSI palette of 16 colours (black, red, green, yellow, blue,
magenta, cyan, white and their bright variants; the published palettes for
Solarized, Gruvbox, Nord, Dracula and Tomorrow Night), so a coloured prompt
and `ls --color` look as in a desktop terminal. The settings preview shows a
prompt, a listing and the 16 colours.

Whether a shell colours its prompt and completes with Tab depends on the
target: the gateway asks for a terminal of type `xterm-256color` and sends
Tab as typed, but a minimal image (Alpine without `bash-completion` or a
`.bashrc`) has neither.

They are stored per user by the control plane (`user_preferences`, one row
per user created on the first change), returned in `GET /auth/session`, and
changed with `PATCH /me/preferences` by the user themselves. The values are
listed in code (`iam.UIThemes`, `iam.TerminalThemes`, `iam.Locales`) and in
the API contract; the database checks only their format. Preferences carry
no security meaning and are not audited.

In the browser a change shows at once and is saved in the background.
Saves run one at a time, in order, because each answer holds every
preference: an older answer must not undo a newer change. If the last
queued save fails, the console reads the saved preferences back. Signed
in, the language comes from the preference alone (`auto` follows the
browser); the language picked on the sign-in page applies only before
sign-in.

Every colour is a CSS custom property (`web/src/theme.css`); the theme is
the `data-theme` attribute of `<html>`. Components never use literal
colours, except the theme previews of the settings screen.

### Two layouts

The console has two layouts for the same pages, chosen with the theme
(product owner, 2026-11-18: "une application, deux habillages"):

- **Console** ("Mix 1", the five first themes): amber status line, rail of
  three-letter codes, IBM Plex Mono, inverse video, character meters.
- **Classic** (`classic`, light, and `classic-dark`): the console's
  identity in a conventional frame (product owner, 2026-12-21, v4; amber
  top bar and Barlow from 2026-11-24, graphite and steel blue before).
  IBM Plex Mono everywhere, as in the console. A thin amber status bar
  (product, organization, search, link to the web terminal, theme, clock,
  name, sign out), a side menu by space and section (§1.1): the spaces as
  segments in reverse video, each page with its three-letter code and its
  name, the open one filled in amber, foldable to the codes; it shows only
  what the caller may open. A breadcrumb above each page, titles in spaced
  capitals, square corners, 1 px rules, no shadows, panels with an
  upper-case title strip, dense ruled tables whose head is underlined by a
  full rule, the selected row in amber, segmented meters, amber main
  buttons.
  The user portal and the console share the same frame. The web terminal
  takes the whole space below the top bar.

A layout switch sits in both top bars (*habillage classique* in the status
line, *Habillage console* in the classic top bar): it saves the `classic`
or `amber` theme at once; the other themes stay in Settings → Appearance.

`<html data-skin>` is `console` or `classic`; `web/src/skin-classic.css`
restyles the shared classes under `.classic`. The layout borrows the
organization of common bastion consoles (top bar, grouped side menu,
breadcrumb), not their look or code.

In both layouts the home page is **Mes accès** (`pages/Workspace.tsx`):
everything the user may open, whatever the protocol, on one page
(`GET /orgs/{orgId}/my-access`, evaluated as the gateways would for each
account and protocol). Each asset is a row with an icon of its kind
(Linux, Windows, Unix, macOS, network, PostgreSQL, MySQL, MariaDB, SQL
Server, Oracle, MongoDB, Redis, Kubernetes: `components/AssetIcon.tsx`),
its name, address and folder, its accounts (the one used last, else the
first with a shell) and one button per way to open it: **Terminal** and
**Fichiers** (SSH), **Telnet**, **Bureau RDP** or **Bureau VNC**,
**Atelier SQL** (the workbench) and **Client natif** (a database token or a kubeconfig, shown
once). Above the list: recent openings and favourites as tiles (a recent
reopens in one click, a favourite never opened yet shows its row), a
search on name, address and tags, and one chip per kind with its count.
The folder tree narrows the list; the search, kinds and folder are sent
to the server, which pages by 50, so hundreds of assets never load at
once. Recents, favourites and the last account of each asset are kept
per browser. Through an external access portal the list holds only what the web
terminal opens (SSH, Telnet).

Acceptance criteria: an asset reachable only by RDP, by a database or by
Kubernetes appears on *Mes accès* with its kind and the matching button;
an administrator never sees it under *Sans accès pour vous*; the kind
chips and the search return the server's matches only.
The classic layout has its own **dashboard** (`pages/ClassicDashboard.tsx`):
figures (active assets, accounts, sessions online, connections today
against yesterday, users who connected over the period), connections per
day over 7 or 30 days with the failed ones apart, recent audit events (in words, see below),
the sessions online (5 newest), the most used assets and the assets by
platform, then the control plane's state. The activity comes from
`GET /orgs/{orgId}/connection-activity?days=&tz=`, with days cut in the
browser's time zone; without `sessions:read` those panels say so and
nothing is asked. Its **Sessions** page (`pages/ClassicSessions.tsx`)
puts online and history as tabs of one panel (the online count from the
activity), a filter on the page shown, user, asset (to the session's
page), account, origin, start, duration and state per row, replay,
commands and files as links, and the termination asked in place under
its row, with its reason; pages go back and forth at the bottom. The
assets page keeps its shared layout, in the classic styles.

## 3. Front-end structure

- React Router for routes, TanStack Query for server state.
- `lib/http.ts`: one `api()` function; the CSRF token from the session is
  sent on every state-changing request; errors are `ApiError` with the
  problem's stable code. A `401` on any request forgets the session and
  the router returns to the sign-in page. Lists that a screen needs whole
  (organizations in the selector, the node tree, the accounts of an asset)
  follow `next_cursor` to the end (`fetchAll`).
- `lib/messages.ts`: French reference strings and English; a missing
  English key is a compile error.
- Routes: `/login`, `/` (portal), `/settings`, `/admin` (dashboard),
  `/admin/assets`, `/admin/assets/:id`, `/admin/policies`, `/admin/audit`,
  `/connect/:target?` (web terminal, every signed-in user). Admin routes need
  `assets:read` (or the installation equivalent); the UI hides what the
  caller cannot do, and the server checks every request regardless.
- Shortcuts: `g h` portal, `g d` dashboard, `g a` assets, `g r` access
  policies, `g s` sessions, `g p` settings, `g t` terminal, `g 1`…`g 3`
  spaces, `g m` fold the menu;
  on the asset list `/` filter, `j`/`k` move, `↵` open, `n` new asset,
  `[`/`]` pages. Ignored while a field has the focus.

## 4. Inventory and account secrets

### Asset tree and tags

The asset list has the folder tree on its left, in both layouts: a folder
shows its assets and those of its sub-folders, "Tous les assets" every one.
The tree is folded (top folders first, ▸ unfolds one) so that it stays
usable with hundreds of folders; the selected folder's ancestors stay
open, and above eight folders a search box keeps the folders whose name
matches, under their ancestors (`lib/tree.ts`).
The folder and the tag filters are kept in the address (`?node=`, `?tag=`).
A "filtrer par tag" field, suggesting the tags in use, adds a tag filter;
each active one is a chip that removes it, and a tag of a row adds it. On
the asset details, a caller with `assets:write` adds a tag (Enter) or
removes one (×), saved at once; an invalid tag is refused with the rule.

### Editing the inventory

With `assets:write`, the asset details offer "modifier": name, address,
platform, protocols (each protocol the platform accepts, with its port),
node and description. Only the changed fields are sent. Choosing another
platform keeps the protocols it accepts, or starts from its defaults; at
least one protocol is required. The "nouvel asset" form offers the same
protocols and ports, prefilled with the platform's defaults, so a target
whose SSH listens on another port (2222...) is declared in one step. With
`accounts:write`, each account can be
edited (credential type, privileged flag, description; the username is
fixed). The type is locked while a secret is stored, as the API requires.

"supprimer" asks for a second click. An asset or an account that has
already been used, or that an access policy names, is refused and the
console says to disable it instead (`ASSET_IN_USE`, `ACCOUNT_IN_USE`).
The buttons appear only with the permissions the API asks for
([INVENTORY](INVENTORY.md) §3).

"gérer les nœuds" on the asset list opens the node tree: create a node at
the top or in another node, rename or move one (never below itself: the
node and its descendants are left out of the choices), and delete an empty
node that no policy names (`NODE_NOT_EMPTY` is explained otherwise).

### Account secrets

On the asset details, a caller with `secrets:write` (or the installation
equivalent) can set, replace or destroy the secret of each account
([ACCOUNT-SECRETS](ACCOUNT-SECRETS.md)). The form asks for what the
credential type takes: a password, or a private key and its optional
passphrase (masked fields, no autocomplete or spellcheck; the pasted key
stays masked until the user ticks "show the key", and browsers without
`-webkit-text-security` blur it instead). The console
never shows a secret: the API has no way to read one back, and the table
shows only whether one is stored and when.

The secret can also be typed when the account is created, in the same
fields: in "nouveau compte" on the asset details, in "nouveau compte
réutilisable" on the accounts page, and in the optional first account of
"nouvel asset" (username, type, then the secret). Empty fields create the
account without a secret, to be stored later. The steps run in order
(asset, account, secret); when a later one fails, the form keeps what
already exists, locks those fields, says what is missing and sends only
the remaining steps on the next submit.

The typed material lives only in the form's state and in the mutation,
which is dropped from the query cache (`gcTime: 0`) when the form closes,
on success or on cancel. Destroying asks for a second click; no browser
dialog is used.

### Accounts page

"Comptes" (`/admin/accounts`, rail code `CPT`, classic menu under
Resources) lists every account of the organization next to the folder
tree: a folder narrows the list to its assets and sub-folders, a search
box filters by asset or account name, and each row says where its secret
comes from: shared (from a reusable account), own, or none.

The "Comptes réutilisables" tab (`?tab=templates`) creates reusable
accounts ([INVENTORY](INVENTORY.md) §2), sets their shared secret with the
same form as an account's, and gives one to folders and assets. Its panel
reads from top to bottom: identity and secret, then the assets that have
it (50 at a time, with a search box past ten), then "Désactiver" and
"supprimer" apart at the bottom (delete only while unused).

"Affecter…" opens a window built for hundreds of folders and assets: the
folder tree on the left, where a box picks a folder whole (sub-folders
included) and a name browses it; on the right the active assets of the
folder browsed, found by name or address and by tag (server-side), 50 per
page with a box for the whole page; an asset under a picked folder shows
as picked through it. The bottom line counts what is picked, shows it as
removable chips on demand and sends it in one request (at most 100
folders and 1000 assets, the API's limits); the result says how many
accounts were created, linked, already in place or in conflict. On the asset details, an account that follows a template is
tagged "secret partagé" with a link to it.

### Directories page

"Annuaires" (`/admin/directories`, rail code `ANN`, classic menu under
Identities; needs `directories:read` or the installation equivalent)
configures LDAP and Active Directory synchronization
([ADR-0029](../adr/0029-directory-sync.md)). The list on top is short (one
row per directory: state, kind, address, schedule, last success, last
error code); the selected directory opens below it in four tabs, kept in
the URL (`?d=<id>&tab=…`):

- **Synchronisation**: "Tester la connexion" (binds and counts the users
  and groups in scope, changes nothing), "Prévisualiser" (a dry run) and
  "Synchroniser maintenant". The result shows the counts and the
  conflicts in words (first ten, then all on demand; the run keeps the
  first 200). When a guard stopped the last run (`MASS_DISABLE`,
  `EMPTY_RESULT`), "Forcer malgré le garde-fou" appears and asks for a
  second click.
- **Groupes**: the directory's groups, searched on the server and shown
  50 at a time, with an "unmapped only" filter. Each is mapped to a
  BastionOS group through a search field (`Combo`) and unmapped with ×,
  which removes only the members the directory brought; a group out of
  the directory's scope is tagged.
- **Historique**: every run, newest first, 20 per page; a row opens its
  counts and conflicts beside the table.
- **Réglages**: the settings, the bind password (write-only, kept in
  OpenBao), editing, and "Désactiver"; "supprimer" is offered only while
  the directory never ran.

The creation form shows the kind's filters and attribute names as
placeholders (left empty, the server applies them), takes the bind
password at once (a retry after a vault failure only stores the
password), and turns StartTLS on for an `ldap://` address since
plaintext is refused. The schedule is on demand, or every 15 or 30
minutes, 1, 4 or 24 hours.

## 5. Access policies

`/admin/policies` (rail `POL`, needs `policies:read` or the installation
equivalent) lists the policies of the organization
([ACCESS-POLICIES](ACCESS-POLICIES.md)), with the rule stated above the
table: a deny wins, no allow means deny, conditions only narrow. Each row
gives the effect with its actions (shells and commands, file downloads,
file uploads), the subjects (`@` marks a group), the targets (a node is
shown as its path with a trailing `/`, an account as `user@asset`) and the
conditions in words (`ssh · mon–fri 08:00–18:00 (Europe/Paris)`).

With `policies:write`, a row opens the policy on a page of its own
(`/admin/policies/:id`, `pages/PolicyEdit.tsx`) and **new policy** opens
`/admin/policies/new` (`?user=…&asset=…&name=…` fills it in; the old
`?new=1` links redirect there). The page has four numbered steps:

1. **Qui**: members and groups, each found by a search on the server
   (`MemberCombo`, `GroupCombo`), chosen ones shown as removable chips.
2. **Sur quoi**: three tabs. *Assets* searches the server (name or address;
   30 results, an icon of the asset's kind) with a box per result;
   *Dossiers* ticks folders in the tree (a folder covers everything under
   it); *Comptes précis* searches accounts (`user@asset`) on the server.
3. **Droits**: allow or deny as two cards; the actions as cards with what
   each one lets the user do; until they are touched they follow the
   effect's default (an allow grants shells and commands, a deny takes
   everything). The protocols are chips, *tous les protocoles* by default.
4. **Conditions**: folded until asked for: source networks, validity
   bounds (the browser's local time, sent as UTC), the IANA time zone and
   the schedule windows (days toggled, `HH:MM` start and end).

Beside the form, **En clair** states the policy as it will act (who, on
what, granted or taken actions, protocols, when) and what is still
missing. The server validates everything again; its message is shown on
refusal. Deleting asks for a second click. A policy granted by a module
is shown read-only, with **revoke** only.

Acceptance criteria: a policy is created without loading every member,
group, asset or account; a policy on RDP only is written by ticking the
RDP chip; a protocol stored outside the chips stays a chip of its own and
is kept on save; the summary always matches what is saved.

**Audit events in words** (`lib/auditText.ts`): the journal and both
dashboards say what happened (« Session ouverte », « Règle d’accès :
modification », « Commande refusée ») and what it was about: the command,
the file, the protocol and asset, the rule or member by name (from the
lists the caller may read, a shortened ID otherwise), the fields changed.
The schema stays in a tooltip; a failure is red, a deletion amber. An
event the console does not know shows its schema's kind.

**Audit space.** Its menu is grouped: *Vue d’ensemble* (the audit
dashboard), *Sessions* (sessions, commands, file transfers, search in
recordings), *Journal* (sign-ins, admin changes, access decisions, the
whole journal) and *Rapports* (export, detections). Sign-ins, changes,
accesses and transfers are the journal filtered on one category, at
`/admin/audit/logins|changes|access|transfers`; the journal also reads
`?actor=&who=&outcome=&category=` so a figure links to its list.
The dashboard (`/admin/audit-overview`) reads
`GET /orgs/{orgId}/audit-summary?days=7|30&tz=`: per day and in total,
sessions, commands and refused ones, transfers, denied accesses, sign-ins
and failed ones, admin changes, all events, plus the six people with the
most sessions. Each figure has a bar per day and leads to its list; beside
them, the last failures in words, the most used assets and open security
alerts.


**À approuver** (`/approvals`, workspace, *Approbations* section) puts
on one page what waits on the caller: commands held at a terminal,
connections to an asset or to BastionOS to confirm (time left shown), then
access requests to approve and access reviews with decisions left. Each
line is approved in one click; a refusal asks why in a line under it. For
who reads sessions, the sessions running now sit beside, each with a link
to watch it. The menu shows the number waiting (50+ past one page of each
list), read every 20 s; the full lists and past decisions stay on their
own pages.

**Simulate an access** sends `POST /access-simulation` with a member, an
account picked through its asset, one of the asset's protocols, and an
optional source address and time. It shows the decision, the reason in
words, the actions granted and the names of the policies that decided. An empty source address
is sent as unknown, so allows restricted to networks do not apply.

**Effective access** on a user's panel (`policies:read`) lists what the
member may open now, from `GET /members/{userId}/access`: each asset, then
one line per protocol and account with its actions and the rules behind
it (`policy_ids`, a deny that takes actions away in red), searched and
paged on the server. The member's address is unknown there, so allows
restricted to networks do not count, as in the simulator.

Members and groups are named only when the caller may read them;
otherwise shortened IDs show. The list page and the simulator still load
assets, members and groups whole (`fetchAll`) to name them, and pick
through a search field
(`components/Combo.tsx`): typing narrows the suggestions (case and accents
ignored, names that start with the text first), at most 30 show with the
count of the rest, arrows and Enter pick. The same field picks the user
of a simulation, the asset of an account, the groups of a user (shown as
chips; a directory membership is shown, not removable) and the member
added to a group, so these screens stay usable with hundreds of each.

### Command policies

`/admin/command-policies` (rail `CMD`, classic menu Access → Command
policies; [COMMAND-POLICIES](COMMAND-POLICIES.md)): the policies in the
order they are tried, searched on the server, with action, match, scope in
words and protocols; an editor (one pattern per line, the server's reason
for a refused regular expression shown under the field); and a **test a
command** panel that shows what the gateway would do and every policy that
matches, the deciding one marked.

## 6. Second factor

The sign-in page continues with the second step when the session's
`mfa_state` is not `complete`: a code (or recovery code) for `verify`, the
authenticator set-up for `enroll` (QR code, key, first code, then the
recovery codes once, with a `.txt` download). Signed-in routes send a
partial session back there, and a `403 MFA_REQUIRED` answer makes the
console read the session again. **Settings → security** (`/settings?s=security`)
shows the app and the recovery codes left, generates new codes, and
removes the app when it is not required. A session with
`admin_without_mfa` shows a red banner under the status bar, in the portal
and the console, linking to that page. Details: [MFA](MFA.md).

**Settings → SSH keys** (`/settings?s=sshkeys`) lists the user's keys (name,
fingerprint, last use), removes them, and adds one: **generate** makes an
Ed25519 key in the browser, sends its public half and downloads the private
one, or **paste a public key**. It gives the `ssh` command to copy
([SSH-GATEWAY](SSH-GATEWAY.md) §1).

## 7. Connections

`/admin/sessions` (rail `SES`, keys `g s`, needs `sessions:read` or the
installation equivalent) lists the organization's connections
([SSH-GATEWAY](SSH-GATEWAY.md) §6): **open** ones by default, refreshed
every 5 seconds, or the **history**, newest first, a page of 50 at a
time. Each row gives the status, the user, `account@asset` and protocol,
the client address, the start, the duration and the end reason or the
administrator's termination with its reason.

With `sessions:terminate`, an open row has a **terminate** button that
opens a form asking for the reason (required, up to 500 characters); the
row then shows "ending" until the gateway closes the connection, within
about 5 seconds. A connection that ended meanwhile is reported as such.

### Live view

With `sessions:monitor` (or `installation:organizations:write`), an
active SSH connection has a **watch** link to `/admin/sessions/:id/live`
([LIVE-MONITORING](LIVE-MONITORING.md)): a reason, then the user's screen,
read-only, at the size of their terminal, with the channel and size shown
above it and a **stop watching** button. When the view ends the page says
why and keeps the last screen.

### Files

With `sessions:read` (or `installation:organizations:read`), a connection
that started has a **files** link to `/admin/sessions/:id/transfers`
([SSH-FILE-TRANSFERS](SSH-FILE-TRANSFERS.md)): the SFTP operations of the
connection in the order they started, 100 per page, with the operation,
the path (and the new name or link target), the bytes of a download or
upload, the outcome (done, failed, refused, interrupted) and the channel.
What goes through a shell is in the recordings, not here.

### Commands

With `sessions:read` (or `installation:organizations:read`), a connection
that started has a **commands** link to `/admin/sessions/:id/commands`
([SSH-COMMANDS](SSH-COMMANDS.md)): the commands observed by the gateway in
the order they were reported, 100 per page, with the command (multi-line
pastes kept), its source (ssh command or terminal), marks for redacted
secrets and truncated commands, the exit status of an ssh command (green
for 0, red otherwise) and the channel. A note says these are observations
and that the recording is the reference.
A command a command policy matched carries a badge with the policy's name
and what it did (refused, alert, exception).

### Recordings and replay

With `recordings:read` (or `installation:audit:read`), a connection that
started has a **recordings** link to `/admin/sessions/:id/recordings`
([SSH-RECORDINGS](SSH-RECORDINGS.md)). The page lists the channels with
their status (stored or lost), times and size. Nothing is downloaded when
the page opens: every replay is audited, so a recording is fetched only
when the auditor clicks **replay** on a channel, and once per channel.

The player replays the asciicast with play and pause, speeds ×1 to ×8, a
position bar and a jump to the end; pauses longer than 2 seconds are
shortened. Seeking backwards replays from the start. A recording that is
not valid asciicast, or that the control plane reports as corrupt, is
refused as a whole rather than shown in part. A recording whose terminal (at the
start or after a resize) exceeds 200,000 cells is not replayed: the SSH
client chooses the size, and the player draws every cell.

The terminal is emulated by `@xterm/headless` (no DOM, nothing typed
reaches anything) and drawn by React as text runs: classes for the 16
base colours of the user's terminal theme, CSSOM properties for 256-colour
and true-colour cells. The xterm.js DOM renderer is not used because it
injects `<style>` elements, which the console's Content-Security-Policy
(`style-src 'self'`) refuses; the policy was kept as it is.

## 8. Web terminal

`/terminal` is the terminal space, opened in a new browser tab from the
menus of both layouts: session tabs on top (shells, files, desktops and
SQL workbenches alike), recent connections, one tree of every asset the
user may open, whatever the protocol, each with the icon of its kind
(filed in their nodes), and favourites on the left, the session or asset pane on the
right, a status line at the bottom, and a connection window (mode,
account, built-in or application, connect automatically) on a double
click ([SSH-WEB-TERMINAL](SSH-WEB-TERMINAL.md)
§1). `/connect/<account@asset>` opens a shell on the account through the SSH
gateway ([SSH-WEB-TERMINAL](SSH-WEB-TERMINAL.md), ADR-0026): the console
asks for a single-use ticket, opens `/terminal/ws` on its own origin (the
policy's `connect-src 'self'` covers it) and sends the ticket in the
first message. The terminal reuses the replay player's emulator and
renderer, with the cursor drawn as a cell of its own; it fits the page
and follows the user's terminal theme. Keys are encoded by the console
(`lib/terminal.ts`): characters come from a hidden field's input event
(dead keys, input methods), the other keys as xterm sends them, in
application cursor mode when the program asks; pastes are bracketed when
the program asks, without escape characters. Ctrl+C copies when text is
selected. A line above the terminal gives the state and the refusal
reason; **reconnect** asks for a new ticket.

The session pane of an open SSH session holds its **sharing**
([SESSION-SHARING](SESSION-SHARING.md)): invite a member by exact
username with a right (observe or control) and a duration, see who is
invited and connected, grant or take back control, revoke. **Shared
sessions** (`/shares`, in the menus of both layouts, for every member)
lists the invitations received, with **join**, which shows the screen
and, while the invitee has control, takes their keys; and the member's
own open SSH connections, which can be shared from there.

## 9. License

`/admin/license` (rail **LIC**, with `installation:license:read`) shows
the license status and edition, why premium modules are limited if they
are, the validity and grace period, the modules, the seats used against
the license's, a seat overage with the date premium modules would be
limited, the installation ID and the trust registry version. It says that
the core never depends on the license. With `installation:license:write`
an administrator imports a license (pasted or chosen as a file, with the
trust registry when one comes with it; a refusal gives its reason) and
removes it after a confirmation.

### Assets an administrator cannot open

Managing an asset does not open it: an administrator gets a session only
through an access policy, like everybody else. So that an administrator
who just created an asset is not left wondering where it is, the terminal
space (left pane) and *Mes accès* list, for administrators only, the
active assets of the organization that are not in their own targets, with
the reason (*aucun compte*, from the asset's `active_accounts`, or *aucune
règle d'accès*) and a link to the fix: the asset page to add an account,
or the policy editor opened on a new allow for the administrator and that
asset (`/admin/policies/new?user=…&asset=…&name=…`). The asset page
shows the same steps (account, secret, policy) while the caller cannot
open it. None of this grants anything.

### Branding (Enterprise Basic, ADR-0104)

*Console › System › Branding* (`/admin/branding`, `installation:branding:write`):
display name, logo for light and for dark backgrounds, favicon, accent
colour, sign-in message, banner (information, warning, critical). The
accent is previewed live, and a table gives, for each theme, the shade
applied and its contrast ratios (text on the page, text on the accent):
every text stays at WCAG AA. The branding shows in the status bar or the
classic top bar, on the sign-in page, in the tab's title and icon. Once the
license no longer opens `branding`, the page is read-only and offers only
"back to BastionOS".

Acceptance: a Basic license opens the page; saving shows the name, logo and
banner at once; a pale or dark accent never gives text under 4.5:1; without
the feature, PUT answers `EDITION_REQUIRED` and the branding stays shown.

## 10. Users and groups

`/admin/users` (`members:read`) lists the organization's users with their
groups, filtered by username, name or e-mail, and counts the users in no
group. With `members:write`, *Nouvel utilisateur* creates a local user,
with an optional initial password set in the same step; the panel of a
user sets a new password (which unlocks the account and ends its
sessions, see [local authentication](LOCAL-AUTHENTICATION.md)), ticks the
groups they belong to (`groups:write`; directory memberships are shown,
not editable) and removes them from the organization after a
confirmation (their account and history are kept).

`/admin/groups` (`groups:read`) lists the groups with their member count.
With `groups:write`, *Nouveau groupe* creates one; its panel renames it,
describes it, disables or re-enables it (a disabled group grants nothing),
adds an active member and removes manual memberships. Access policies
name these groups as subjects.

The rail shows them as `UTI` and `GRP`; the classic menu groups them under
*Identités*.

### Administrative roles

A member holds no administrative right by default: only `organization:read`
of their organization, and the workspace. What they may connect to is
decided by access policies. The two built-in roles (`org_admin`,
`org_auditor`, [ADR-0006](../adr/0006-authorization-model.md)) are given in
the console:

- With `roles:write`, *Nouvel utilisateur* offers a role: none (default),
  auditor or administrator. The user is created first; if the role is
  then refused, the form stays open to say so and offers to open the
  user, where the role can be given again.
- With `roles:read`, the users and groups lists have a *Rôle* column
  (roles held directly or through an active group), and both panels list
  the roles held. A role that comes from a group says so (*par le groupe
  …*) and is changed on the group.
- With `roles:write` (or `installation:organizations:write`, as the API
  accepts), the roles are checkboxes on both panels. Removing the
  last installation administrator is refused (`409 LAST_ADMIN`) and the
  reason shows.

Acceptance criteria: no role is preselected at creation; without
`roles:write` no role control shows; without `roles:read` neither the
column nor the panel section shows; a change refreshes the caller's own
permissions.

Three roles by function ([ADR-0044](../adr/0044-roles-by-function.md))
are given the same way and add up: *opérateur* (inventory, accounts,
secrets), *gestionnaire d’accès* (groups and policies), *superviseur*
(sessions and recordings). The menu shows each of them its own pages only.
On the Organizations page, a member who holds several roles shows them
all; they are changed on the user's panel.

Custom roles ([ADR-0045](../adr/0045-custom-roles.md)) are defined on
*Console › Identités › Rôles* (`/admin/roles`, `roles:read` to see it,
`roles:write` to change it). The page lists every role, built-in ones
first, with the rights each grants by part of the console; a built-in role
is read only and can be the start of a new role. The form ticks rights by
part of the console; ticking a right to change ticks its read, and
unticking a read unticks what needs it. Rights a custom role may not hold
(giving roles, directories and SSO configuration) are not offered. A role
still given cannot be deleted. Custom roles then show in every role picker
after the built-in ones, by name.

Supervision scopes ([ADR-0069](../adr/0069-supervision-scopes.md)) are
set on *Console › Identités › Supervision* (`/admin/supervision`,
`roles:read` to see it, `roles:write` to change it). The page lists who
oversees whom, filtered and paged on the server. *Rattacher* picks a
supervisor (a user or a group) and what they oversee (a group, a user or
the whole organization) through search fields that query the server; the
supervisor stays chosen to attach several targets in a row. A click on a
user shows everything they see, links chained, searched and paged on the
server. On the session and command pages, a caller who does not see the
whole organization reads how many people their lists cover.

Acceptance criteria: with 400 members, groups and links, no list loads
whole; without `roles:write` nothing attaches or detaches; a supervisor
with no link reads that they only see their own sessions.

The console opens to whoever holds a right beyond `organization:read`. The
dashboard, assets, zones and connectors need `assets:read`; without it,
`/admin` leads to the first page the caller may open.

In the `system` organization administrator and auditor reach the whole installation;
the console names them *administrateur de l’installation* and *auditeur de
l’installation* there, never "admin of system".

### Organizations page

*Console › Système › Organisations* (`/admin/organizations`), for callers
with `installation:organizations:read`. One account per person, a
membership and a role per organization: an installation administrator, an
administrator of `proxmox`, an auditor of `clients` are the same account.

- The table lists every organization, the installation's first; `/`
  filters, `n` opens *Nouvelle organisation* (identifier and display name,
  with `installation:organizations:write`), Esc closes the panel.
- The panel renames, disables or re-enables (never the installation's).
- With `installation:users:write`, *ajouter un utilisateur existant*
  searches the installation's users on the server (`GET /users?q=`, 30
  results at a time) and adds the one picked, with the role chosen above
  (none by default). Each member has a role selector (one role at a time
  here) and *retirer*. The members list is filtered once it holds more
  than 10 and shows at most 200 rows.
- With `installation:users:read`, a user's panel lists all their
  organizations with the role held in each, a role from a group marked
  *(par groupe)* (`GET /users/{userId}/organizations`).

Acceptance criteria: without the write rights the page is read only; the
installation cannot be disabled; adding a member never creates an account.

## 11. Audit trail

`/admin/audit` lists the organization's hash-chained trail, newest first,
fifty events a page. The filters are applied by the server (EP-AUD-02):
a category (sign-ins, administration, access, sessions, commands,
transfers, recordings), the outcome, a first and a last day (both
inclusive, in the browser's time zone) and an actor, chosen by clicking a
user in the actor column and shown as a chip that removes it. Changing a
filter starts again from the first page.

`/admin/commands` (**Commands**, shown with `sessions:read`) lists what
was run through the bastion across every connection
([SSH-COMMANDS](SSH-COMMANDS.md) §4): date, command, decision (accepted,
refused, alert, with the policy as a hint), user, asset, account and a
link to the session. A search field for the command, the decision as
tabs, text fields for user, asset and account (no list to scroll, so it
holds with hundreds of each), the protocol and a first and last day;
clicking a user, asset or account in a row keeps only it. The filters are
kept in the address. The date header reverses the order; a row unfolds
to the whole command, its policy, source, exit status and links to the
session's commands and recording. The foot shows the number of matches,
the page size (25 to 200) and the pages; **export as CSV** downloads
the matches of the current filters. Keys: `/` search, `[` `]` pages.

`/admin/recording-search` (**Search recordings**, shown with
`recordings:read` or `installation:audit:read`) finds the sessions whose
terminal displayed a text or whose commands hold it, with each hit and
**replay from here** ([RECORDING-SEARCH](RECORDING-SEARCH.md) §4). The
replay page takes `?channel=N&at=SECONDS` and opens that channel at that
moment.

## 12. Later items

- Sign-in with WebAuthn (passkeys).
- Effective access views.
- Organization default theme set by administrators.
- Density and text size settings shown in the mockup.

## 13. Tests

- `web/src/App.test.tsx`: sign-in (refused then accepted, portal without
  console link), non-admin kept out of the console, theme applied and
  saved with the CSRF token, switch to the classic layout and back (side
  menu by permission, breadcrumb, portal in the same frame),
  `pages/Terminal.test.tsx` "my access" (folder paths, filter, favourite
  card, connect opening the session, recent card, another account), rollback on failure, sign-in page (not a
  restored session) when the session expired while saving, quick
  successive saves kept in order, saved values shown after queued saves
  all fail, `auto` language following the browser, asset list with node
  paths built from two pages of nodes, and asset details.
- `web/src/pages/Identities.test.tsx`: users with their groups, creation
  with an initial password, a short password refused with its reason, a
  group picked by search in a user's panel, the layout switch of the status line;
  in the classic layout, a group created and a member added.
- `web/src/pages/Accounts.test.tsx`: a reusable account created, its
  secret sent, then given in the window to a folder (its assets shown as
  picked through it) and to an asset found by name, the picks reviewed
  and the outcome shown; in the
  classic layout, every account listed with where its secret comes from.
- `web/src/pages/Directories.test.tsx`: a directory created with its
  password and the kind's defaults left to the server, tested, previewed
  (conflicts in words) and run; a run stopped by a guard forced after a
  second click; directory groups searched on the server, mapped through
  the search field and unmapped; an auditor sees no action.
- `web/src/lib/tree.test.ts`: the folder tree folded, opened by the user
  and by the selection, and narrowed by a search.
- `web/src/pages/Tags.test.tsx`: the asset list narrowed by a folder
  (with its sub-folders) and by a tag, the tag chip removing the filter;
  tags added and removed on an asset, an invalid one refused; the terminal
  menu entry opening a new tab.
- `web/src/pages/NoAccess.test.tsx`: an administrator sees the assets
  they cannot open, with the reason, and the policy editor opens filled
  in; a user who is not an administrator does not, and no asset list is
  asked for.
- `web/src/pages/ClassicDashboard.test.tsx`: figures, connections per
  day, sessions online and most used assets, with the browser's time
  zone; without `sessions:read` no activity is asked for.
- `web/src/pages/ClassicSessions.test.tsx`: sessions online with their
  count, filter, termination with a reason in place, an auditor without
  the button, history paged.
- `web/src/pages/Policies.test.tsx`: policy list in words, creation from
  the pickers with a taken name shown then accepted, deletion on the
  second click, read-only caller without editor, simulation naming the
  deciding policy, day runs and list splitting.
- `web/src/pages/Connections.test.tsx`: open connections then history,
  no terminate button for an auditor, termination with a trimmed reason
  and the row marked as ending, an already ended connection reported,
  durations.
- `web/src/pages/Recordings.test.tsx`: asciicast parsing and pause
  shortening, recordings link for auditors only, no download before a
  click, replay to the end at the recorded size, seeking back replays from
  the start, playing from the end starts over, corrupt and unreadable
  recordings refused.
- `web/src/lib/terminal.test.ts`, `web/src/pages/Connect.test.tsx`: web
  terminal ([SSH-WEB-TERMINAL](SSH-WEB-TERMINAL.md) §5).
- `web/src/lib/screen.test.ts`: base, 256 and true colours, inverse and
  attributes drawn from a real headless terminal; theme variables.
- `web/src/pages/Audit.test.tsx`: category, outcome, actor and dates
  sent to the server, an empty result named as such, the last day
  included.
- `web/src/pages/MFA.test.tsx`: code after the password with a wrong code
  shown then accepted on the new session's token, a partial session sent
  back to the second step and signing out, an administrator's set-up with
  recovery codes shown before the portal, `MFA_REQUIRED` reading the
  session again, regenerating codes and removing the app, no removal when
  required.
- `internal/service` `TestPreferencesEndpoints`: defaults, partial
  changes, session content, refused values, isolation between users,
  inventory summary.
