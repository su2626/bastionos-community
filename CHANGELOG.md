# Changelog

Each version of BastionOS is a tag `vX.Y.Z` of this repository and the same
tag of `bastionos-premium`. A tag publishes the Community images on
`ghcr.io/su2626/bastionos/<service>:X.Y.Z` (and `X.Y`), the deployment
bundle `installer:X.Y.Z`, and the signed Enterprise archive
`bastionos-enterprise-X.Y.Z.tar.gz` in the release bucket. The CI refuses a
tag whose version has no section here or differs from the Helm chart's.
How to cut a version: [docs/deployment/RELEASING.md](docs/deployment/RELEASING.md).

## [1.6.6] - 2027-01-01

One console, dark or light; assets in folders, deleted on approval; a
two-sided SFTP client; recordings in your own S3 bucket; and Active
Directory and single sign-on that follow the accounts closed elsewhere.
Upgrade with `sudo bastionos upgrade 1.6.6` (database migrations 0112 to
0118, applied by the upgrade).

After the upgrade:

- **Database clients that pinned the certificate.** The certificate of the
  database gateway now names the bastion, with the same key. A client that
  was given the previous certificate file must be given the new one
  (`deploy/compose/.secrets/db-listener-tls/cert.pem`). Kubeconfigs already
  downloaded keep working.
- **Single sign-on with OpenID Connect.** Add `offline_access` to the scopes
  of the providers you already have, so that an account disabled there loses
  its access here.
- **Active Directory.** Expired accounts are disabled, and users renamed in
  the directory renamed here, at the first synchronization: run a preview
  first. A sign-in name claimed by the directories of two organizations
  opens no session any more: remove it from one of them.
- **Scripts.** Deleting an asset through the API is now a deletion request,
  and the storage of the recordings is changed from the console only, no
  longer with an API token.
- **High availability, witness already in place.** It received, when it
  joined, shared secrets that it does not use. Once it runs 1.6.6, delete
  them ([HA-TWO-HOSTS.md](docs/deployment/HA-TWO-HOSTS.md#a-witness-that-joined-before-166)),
  and renew those that someone else may have read there.

### Added

- **Folders in plain sight, and assets filed by a drop** (Community). The
  Assets page shows its folders with the number of assets in each, and what
  is filed nowhere under *No folder*. Drag one or several ticked assets onto
  a folder, or pick the folder from a list, to file them; each move can be
  undone. Folders are created, renamed, moved and deleted in place. What the
  console called nodes is now called folders everywhere, in the six
  languages; the API keeps `nodes`. In the asset list and its CSV export,
  `node_id` set to the nil UUID keeps the assets in no node, and the list of
  nodes counts the `assets` of each
  ([INVENTORY.md](docs/features/INVENTORY.md)).
- **Three machines with your own OpenBao** (Enterprise). `bastionos ha init`
  no longer refuses an installation that uses an external OpenBao:
  BastionOS replicates PostgreSQL and the storage on the two hosts and the
  witness, and OpenBao stays yours, at one address. The witness then runs
  etcd and a small health service instead of an OpenBao node
  ([HA-TWO-HOSTS.md](docs/deployment/HA-TWO-HOSTS.md#with-your-own-openbao),
  ADR-0146 amended).
- **Session recordings in your own S3 bucket, with Compose** (Community).
  `sudo bastionos recordings storage s3` tests the bucket, copies the
  recordings already made and switches to it; they no longer stay on the
  host's disk. `bastionos recordings storage local` goes back. Nothing
  changes for an installation that does not run it
  ([RECORDING-STORAGE.md](docs/deployment/RECORDING-STORAGE.md), ADR-0163).
- **The bucket of the recordings, chosen in the console** (Community).
  *Settings > Recordings* sends the session recordings to an S3 bucket:
  the bucket is tried before it is saved, the change needs no restart and
  cuts no session, and it holds for every host. The recordings already made
  stay readable where they are, or are moved with one button
  ([RECORDING-STORAGE.md](docs/deployment/RECORDING-STORAGE.md), ADR-0166,
  migration 0117).
- **Files from one asset to another** (Community). The left side of the SFTP
  tab shows this computer or another asset: files and folders go straight
  from one to the other through BastionOS, never through the computer. Each
  asset keeps its own rights and its own trace: a download on one, an upload
  on the other, tied together in the audit. A copy that does not come whole
  replaces nothing
  ([SSH-WEB-TERMINAL.md](docs/features/SSH-WEB-TERMINAL.md)).
- **An approver adjusts an access request** (Access Workflow). Before
  accepting, they may change the duration, up to the workflow's longest, and
  the start; the reason is then required, shown to the requester and kept in
  the audit, as is the comment of every approval. The change is refused when
  the workflow would ask for other approvals with it. *My access*, when
  empty, offers to ask for an access to those a workflow lets.
- **Old assets can be deleted**, even once used or named by a rule, and
  free their place in the license. The request says whether to keep the
  history of the asset (sessions, recordings, commands, file transfers) or
  to erase it. Erasing needs the right `history:erase` (administrators only,
  unless a custom role gives it). The audit log always stays
  ([INVENTORY.md](docs/features/INVENTORY.md#deleting-an-asset), ADR-0164).
- **The deletion of an asset is asked for, then approved.** Whoever sees an
  asset can ask, with a reason; the asset then shows who asked, and nobody
  can ask twice. A supervisor or an administrator other than the requester
  approves, once the asset is disabled. `assets:delete` is now the right to
  approve: operators no longer hold it. Disabling an asset is a right of its
  own, `assets:disable` (administrators, operators, and the custom roles and
  API tokens that could edit an asset before). `DELETE
  /orgs/{orgId}/assets/{assetId}` is replaced by deletion requests
  (ADR-0165).

- **Active Directory as Windows writes it** (Community). Users sign in as
  `bob@corp.example` or `CORP\bob`, in the console and through the SSH
  gateway; accented names lose their accents instead of being left out;
  a user renamed in the directory is renamed here. `BASTION_DIRECTORY_HOSTS`
  gives the address of domain controllers that the DNS does not know
  (ADR-0029, ADR-0030, migration 0113).
- **Single sign-on follows the provider** (Enterprise). A user that the
  OpenID Connect provider no longer accepts loses their sessions, tokens and
  connections within about a minute. `BASTION_SSO_CA_FILE` (Helm:
  `controlplane.ssoCAConfigMap`) trusts a provider whose certificate is
  private, and the sign-in page says why a sign-in is refused (ADR-0031).

### Changed
- The console has one look, dark or light, calmer and better organised
  (ADR-0015). The *Console* and *Classic* layouts are merged: a neutral top
  bar, a menu of 22 entries whose related pages are tabs, symbols for
  recurring actions, folders that fold, and amber kept for the open tab, the
  main action and what waits for someone. A theme chosen before becomes dark
  or light, whichever it was closest to.
- The web terminal keeps the room for the sessions: one bar on top, one tree
  with the favourites first, the recent connections in the new tab, the
  layouts and the terminal's theme behind one symbol, and the actions of the
  session in the status line.
- The SFTP tab is a two-sided client: this computer on the left, the server
  on the right, the transfers below. Files and whole folders go by drag and
  drop, double click or the arrows; a transfer can be stopped, and folders
  browsed meanwhile. Chrome and Edge can open a folder of the computer;
  elsewhere files are dropped or chosen, and folders download as a ZIP
  archive. A file being replaced stays as it was until the new one is whole.
- The dashboard says what waits for someone first. The recent events, the
  most used assets and the breakdown by platform left it: the audit overview
  and the asset list have them.
- A row of the asset list opens its sheet beside the list; two dots count
  and filter the active and the disabled assets.
- The panic mode page tells the targeted freeze from the full one, shows from
  the start whether OpenBao can be frozen too and why not, and warns when no
  key holder could lift a full freeze.
- The License page has one import field: the license file already carries its
  trust registry. A registry alone, to revoke an isolated license, goes in the
  same field, and `controlplane license import` takes it too.
- "Freeze BastionOS and OpenBao" works with the bundled OpenBao, on one host
  or three: every node is sealed, and stays so while the freeze lasts. After
  the lift, `sudo bastionos unseal` on each host opens it again; no key is
  asked. The page says "sealed" only once every node is.
- An external OpenBao cluster is sealed whole too, and the page sends each
  unseal key to all its nodes. If you allowed sealing, render the policy again
  (`controlplane openbao policy --allow-seal`): it now reads `sys/ha-status`.
- The panel beside a list (users, groups, organizations, roles, zones, site
  gateways, external access portals, supervision, reusable accounts, audit
  export) has clear parts, and its boxes line up with their names. Forms with
  boxes or choices follow the same layout. Explanations moved behind a small
  « i ».
- E-mail notifications are one grid: a column per recipient, other addresses
  added on demand, and a single save for every change.
- The settings of an access workflow no longer ask for an asset twice: one
  field takes assets with all their accounts, the other finds a single
  account, as `root@web-01`.
- The `.rdp` file of a desktop opens in full screen instead of a small
  window. Back in a window, the picture is scaled to fit it.

### Security

- Active Directory: an expired, locked or removed account no longer signs in,
  by password or SSH key, and its sessions, tokens and connections end within
  a minute. A wrong password given to BastionOS can no longer lock the
  Windows account: the last attempts of the domain's policy are kept for its
  user (ADR-0029, ADR-0030, migration 0112).
- High availability: a new witness receives its own certificate and the files
  it runs with, no longer the other secrets of the cluster.

### Fixed

- **`kubectl` accepts the bastion's certificate.** The certificate Kubernetes
  and database clients see was made for `localhost` only, so that `kubectl`
  on another computer refused it. It now names the address of the bastion
  (`BASTION_DB_PUBLIC_HOST`), DNS name or IP address. An existing
  installation gets it with the upgrade, with the same key: kubeconfigs
  already downloaded keep working. A certificate of your own is never
  replaced. A database client that pinned the previous certificate file
  must be given the new one.
- File and recording sizes are written in the unit of the language: *KiB*,
  and *Kio* in French only.
- *My access* no longer cuts the notes under an address, such as a requested
  deletion or the end of an access.
- High availability with everything included: PostgreSQL of the first host
  no longer hangs at its first restart. Its data was taken for a single
  host's and started outside the cluster, where it waited for a standby
  that could not reach it. A host already stuck comes back with the upgrade.
- High availability: the first connections after a restart are no longer
  refused ("target address refused") when the site's DNS answers only part
  of the gateways' questions. They waited for the address of `postgres`,
  a name that does not exist on these hosts.
- High availability behind your own reverse proxy: the console follows the
  host that serves, instead of answering 503 after a failover (ADR-0147).
- High availability: after a failover, the gateways of the host that takes
  over have their access to OpenBao at once. A remote desktop opens again
  after the SSH gateway restarts.
- High availability with a Standard license: no more false critical alert
  "control plane unreachable" after a failover.
- Remote desktops: Windows' own client (`mstsc`) connects; a desktop that
  refuses the account says so, and the audit records a failure; the
  recordings show the mouse where it was, and play back desktops with
  accented characters.
- With an external OpenBao, sessions are recorded again: the gateways had
  lost the volume of their recordings, and refused the session.
- Compliance Center: video exports and monthly reports accept every time
  zone.
- The sign-in page no longer says *community* on an Enterprise installation.
- On a phone, no page of the console is wider than the screen any more: the
  audit dashboard, compliance, identity providers, ad hoc commands and the
  access rule editor were.

## [1.6.5] - 2026-12-25

Connected and isolated licenses, internal certificates that last, and
corrections of sign-in rules and stored secrets. Upgrade with `sudo
bastionos upgrade 1.6.5` (database migrations 0110 and 0111, applied by the
upgrade).

After the upgrade:

- **Internal certificates.** They now last ten years, and the upgrade renews
  those of earlier versions, which lasted one year: nothing to do on a
  single host. In high availability with everything included, copy them once
  from the first host to the two others
  ([HA-TWO-HOSTS.md](docs/deployment/HA-TWO-HOSTS.md#certificates)).
- **Sign-in rules to confirm.** Open Console > Identities > Sign-in rules.
  A rule marked "organization to confirm" chooses its users by the name of a
  group that several organizations, or none, have. Edit it, check the
  organizations next to the group, and save: the mark goes away. Until then
  the rule decides as before. In high availability, change no sign-in rule
  before every host runs 1.6.5.
- **Scripts.** A script that changes the destination of a stored secret must
  send the secret too, and one that writes a sign-in rule with a condition
  on `group` must name its `organizations`.

### Added
- Connected and isolated Enterprise licenses (ADR-0162, migrations
  0110 and 0111).
  With a connected license, the answer to the daily report is signed by the
  Control Center: a revocation applies at once, and after 14 days without
  an answer the Enterprise functions close as at the end of a license,
  until the next contact. The console warns the administrators after two
  days and gives the date. An isolated license makes no contact and never
  closes for it. A license that a newer one replaces stops 14 days after the
  new one starts, and is refused once the new one is imported. A signed file
  extends the 14 days when the Control Center
  cannot be reached. Licenses already issued are unchanged; open sessions,
  data, audit, the core and local administrators are never touched.
- `BASTION_OUTBOUND_PROXY` and `BASTION_OUTBOUND_CA_FILE` (Helm:
  `controlplane.outbound`): the daily contact, the check for a newer release
  and the download of the Enterprise archive through an HTTP proxy.

### Fixed
- The internal certificates were made for one year and never renewed: an
  installation would have stopped a year after it was installed. They now
  last ten years, and `bastionos upgrade` and `bastionos apply` renew those
  of earlier versions without a stop. High availability: see
  [HA-TWO-HOSTS.md](docs/deployment/HA-TWO-HOSTS.md#certificates).
- `bastionos upgrade` could end with "the stack did not become healthy" when
  PostgreSQL was restarted before the control plane, whose instance lease
  then lasted a minute; the same after the control plane was killed.
- A license imported with `controlplane license import` waited for up to a
  day for its first contact with the Control Center.
- High availability with everything included: once the three machines were
  upgraded, the "versions" check stayed red, the witness being shown with
  the version it had joined with. The witness now announces its own.
- `bastionos upgrade` warned that HTTPS did not answer while the console
  was still starting: it now waits up to a minute.
- Sign-in rules: a condition on a group names the organization of the
  group. Existing rules are bound to the organizations that have a group of
  this name and decide as before; those with several or none are marked
  "organization to confirm" in Console > Identities > Sign-in rules. The
  API asks for `organizations` in a condition on `group`.
- A stored secret now belongs to the server and the account it was typed
  for: changing them asks for it again, and nothing is sent, tested or
  synchronized until then. Other settings keep it. This covers the SMTP
  relay, LDAP and Active Directory, RADIUS, the audit export, the SMS
  gateway, OpenID Connect providers and the channels of Access Workflow.
  A script that changes a destination must send its secret too.
- An LDAP or Active Directory server on a link-local, unspecified or
  multicast address is refused; private addresses and the loopback stay.

## [1.6.4] - 2026-12-24

Corrections of high availability with everything included. Upgrade with
`sudo bastionos upgrade 1.6.4` (no database migration), the three machines
before any of them restarts; on a witness installed by 1.6.0 to 1.6.3, see
[HA-TWO-HOSTS.md](docs/deployment/HA-TWO-HOSTS.md#upgrades).

### Fixed
- A machine that had joined left the OpenBao cluster at its next restart,
  and a complete stop of the three machines split the cluster: the members
  that joined now come back as members, those installed by an earlier
  version included.
- `bastionos join-finish` on a new machine failed to fetch the Enterprise
  archive (`openbao-identities ... no such file or directory`).
- `bastionos upgrade` on the witness failed for want of a control plane.

## [1.6.3] - 2026-12-23

The hosts' time, e-mail, off-host backups, SSH keys and the terminal menu,
service accounts and rules by attribute. Upgrade with `sudo bastionos
upgrade 1.6.3` (database migrations 0104 to 0109, applied by the upgrade).
The description of an asset is now shown to the users who may open it.

### Security
- Second-factor codes: from the 15th wrong code of a user, from any session
  or address, the next ones are refused for 10 minutes, on the console and
  the SSH gateway. No account is locked (ADR-0019 amended).

### Added
- SSH keys (Settings > SSH keys, Community): each user pastes a public key
  or has one made by their browser, which downloads the private key once;
  BastionOS stores the public key only. The key replaces the password on
  the SSH gateway, and the authenticator code is still asked. A new
  password removes the user's keys; those of a single sign-on user need a
  sign-in through the provider within 7 days (ADR-0161, migration 0109).
- Terminal menu: `ssh -p 2222 alice@bastion`, without a target, lists the
  machines the user may open, with their platform and remarks. Type to
  search, choose with the arrows, Enter to connect; leaving the machine
  comes back to the list. Right shows a machine's details, Tab the folders
  (ADR-0161).
- Rules: users and targets chosen by attributes (username, e-mail, group;
  name, address, platform, tag, node, account) in sign-in rules, access
  policies, masking and clipboard policies; address ranges `a-b` next to
  networks; access policies for every user or every asset, accounts by
  name, and priorities (ADR-0160). Use them once every node runs this
  version.
- Sign-in rules: the action "Notify" lets the sign-in through and tells
  the chosen users (Sign-ins to confirm, view "Notices").
- Data masking: the text a masked value shows can be chosen.
- Clipboard policies (Console > Access control > Clipboard): copy and
  paste on remote desktops allowed or refused per user, asset and
  account, with limits.
- Schedules are drawn on a week grid of half hours.
- The hosts' NTP sources chosen in the console (Settings > time,
  Community): each host left as it is (default), public pools, or 1 to 10
  internal servers. The `bastionos` command applies them every minute to
  chrony or systemd-timesyncd, and the page shows each host's state,
  source and offset (`bastionos ntp status` on the host) (ADR-0156).
- E-mail (Community): the installation's SMTP server (Settings > e-mail,
  STARTTLS or TLS always; for a private authority, `BASTION_SMTP_CA_FILE`
  in `.env` or `controlplane.smtpCAConfigMap` in the Helm chart)
  with a test message, and 14 notifications each organization sets in
  Console > Notifications: security events to the administrators, requests
  to approve to their reviewers, access granted, refused, about to expire
  or expired to the person concerned. Messages are in French or English
  (ADR-0157).
- Service accounts: one privileged account per asset, kept for BastionOS
  to set the secrets of the others. No access policy can give it to a
  person and My access never shows it. It signs in with an SSH certificate
  signed for each connection, or with a password or key of its own, rotated
  as soon as it is stored. Rotations through it are Enterprise Standard
  (Secrets Autopilot) (ADR-0153).
- Reusable accounts (account templates) can give each asset a secret of
  its own (Standard, Secrets Autopilot): applying the template creates the
  account on each machine through the asset's privileged account and sets
  a generated password or key, with what could not be pushed listed per
  asset. Any template can set password rules (length, symbols, symbols left
  out) that every password generated for its accounts follows. The new
  asset form can give templates to the asset it creates (ADR-0154).
- Scheduled backups copied off the host (ADR-0155, Community):
  `bastionos backup target s3|sftp|dir` (an S3-compatible bucket, an SFTP
  server whose key is confirmed once then pinned, or a mounted directory),
  `bastionos backup schedule hourly|daily|weekly` (systemd timer or cron)
  with a retention by count on both sides, and `bastionos backup list` /
  `fetch` to bring an archive back for `bastionos restore`. Each copy is
  the whole backup encrypted with the passphrase, so the storage sees
  nothing in clear. The content can be chosen (`--only database,data,
  config,logs,recordings`); backups now also save the configuration
  (encrypted) and the services' logs. The passphrase is kept on the host
  for unattended runs, after the operator confirms it is stored in a
  vault.

### Fixed
- Command policies and command records on a terminal: a line typed while
  the terminal displays something else (the messages of a login, a
  background job) is checked and recorded whole (ADR-0034).
- Docker Compose: `BASTION_LOGIN_BLOCK_AFTER` and `BASTION_LOGIN_BLOCK_MAX`
  set in `.env` now reach the control plane, as they did with Helm.
- Enterprise: on a host whose Docker uses the containerd image store (the
  default of a recent Docker installed from scratch), `bastionos upgrade
  --edition enterprise` refused a sound archive ("the loaded image is not
  the manifest's"). Both image stores are now accepted, each image still
  bound to the signed manifest (ADR-0158).

## [1.6.2] - 2026-12-21

Fixes found by running 1.6.1 in high availability on three hosts and by
its penetration test, the console in six languages and the new Classic
look. Upgrade with `sudo bastionos upgrade 1.6.2` (no database
migration).

### Security
- Sign-in: from the 5th failed login of a username, from any address, its
  next attempts are refused (`429`, the wait in `Retry-After`) for 1
  minute, doubled by each further failure, at most 15 minutes. Until now
  only a slowdown applied, which guesses sent in parallel or from many
  addresses got around. The account
  is never locked: the wait ends by itself and sign-in by security key or
  single sign-on is not held. `BASTION_LOGIN_BLOCK_AFTER` (0 turns it off)
  and `BASTION_LOGIN_BLOCK_MAX` (ADR-0019 amended).
- Console: the web service now sends `Strict-Transport-Security` on every
  answer that reached the browser over HTTPS, whether through BastionOS's
  own TLS or a reverse proxy of the operator (named by
  `X-Forwarded-Proto`). Behind a reverse proxy the console had none.

### Added
- Console in German, Italian, Spanish and Portuguese, next to English and
  French: the six languages of the website.
- License: the file of the customer portal, `{"license": ..., "registry":
  ...}`, imports in one go (console, API and `controlplane license
  import`), even pasted whole in the license field; `license inspect`
  reads its registry without `--registry`. The registry is still checked
  against the embedded roots.
- High availability: `sudo bastionos ha firewall` closes the replication
  ports (etcd, Patroni, OpenBao, SeaweedFS, the gateways' peer port) to the
  rest of the network, keeping them open only to the peers, this host and
  the local Docker networks. The ports already carry mutual TLS, so this is
  defence in depth. Every `bastionos apply` of an everything-included host
  sets it, the witness's too (it was left open where nobody ran the
  command); `sudo bastionos ha firewall off` keeps it off on a host.

### Changed
- Console, classic layout (light and dark): redrawn in the console's
  identity. IBM Plex Mono everywhere, a thin amber status bar, a side menu
  with each page's code and name and the spaces in reverse video, the open
  page and the selected row in amber, titles in spaced capitals, ruled
  tables. Barlow is no longer shipped.

### Fixed
- Console: the Spanish and Portuguese words for taking part in a shared
  session no longer use a term the public repository refuses (it stopped
  the first publication of 1.6.2, which was tagged again with this fix).
  Every pull request now runs the public repository's checks.
- High availability: a host joining from the console could not fetch the
  Enterprise archive on a fresh machine (the OpenBao identity folders did
  not exist yet), so the join stopped; they are now created first.
- Desktop client: the Windows build could not check out the code (a file
  named `nul.go`, a reserved name on Windows) and the AppImage failed in
  linuxdeploy; both installers build again.
- Documentation: restoring a high-availability installation of three
  machines (BACKUP-RESTORE.md): etcd is started on the first host before
  the restore, then the other hosts join with `bastionos apply`.
- High availability: the keepalived container could not carry the virtual
  IP. keepalived writes runtime state across `/run`, but the container
  mounted only `/run/keepalived` writable on an otherwise read-only root, so
  it exited at start; `/run` is now a writable tmpfs. The launcher also
  recreates its runtime directory and clears any stale pid files, which
  keepalived would otherwise read as a daemon already running.
- High availability: on a fresh installation the `ha-vip` volume stayed
  owned by root, so the (non-root) control plane could not write
  `keepalived.conf` and the virtual IP never came up. A short-lived step
  now sets the volume's owner before the control plane starts.
- Installer (reverse-proxy mode): the install asks for the reverse proxy's
  address and records it in `BASTION_TRUSTED_PROXIES`, so the audit and the
  source rules see the real client, not the proxy; the closing summary no
  longer runs the label into the value ("Reverse proxy vershttp://…") and no
  longer shows the public hostname as the proxy's target.
- Hypervisor import: when the hypervisor returns no machine, the preview now
  explains it (often a Proxmox token that cannot see the VMs under Privilege
  Separation, rather than an empty inventory) instead of showing an empty
  list silently, and the control plane logs the empty read.
- High availability: `bastionos backup` and `bastionos restore` reach
  PostgreSQL again in a bundled HA installation. Patroni runs it on a socket
  under `/tmp/bastionos-ha`, not the default path, and the connection needs
  the login password; both now use them (the password through the
  environment, never a command line). The backup also fails clearly on a
  database connection error instead of silently skipping the module
  databases and recording the migration version as unknown.

## [1.6.1] - 2026-12-20

Security fixes found by the audit and the penetration test of 1.6.0,
mostly in high availability, and the installer behind an HTTP proxy.
Upgrade with `sudo bastionos upgrade 1.6.1` (one database migration,
0103, and a new OpenBao join token created by the upgrade).

### Security
- High availability (ADR-0150): the shared files a joining host gets no
  longer hold the root token of OpenBao nor the key of the internal CA.
  They were stored in OpenBao where the control plane reads, which made
  its token worth root of OpenBao. A joined host now bootstraps with a
  join token limited to its services' AppRoles; the next `bastionos
  apply` on the first host replaces the stored files and destroys their
  older versions.
- High availability: setting or clearing the virtual IP and forgetting a
  host now ask for a second-factor code, as joining a host does, and are
  closed to API tokens. The virtual IP must be a host address of the
  network its prefix names, with every listed host in that network: it
  can no longer be the network or broadcast address, nor a loopback,
  link-local, multicast or reserved one.
- High availability: the keepalived and HAProxy containers accept only the
  lines the control plane writes (ADR-0151). A configuration with another
  line (a script, `notify`, `include`, `program`, external check, Lua) is
  refused and the last one keeps running, so a control plane can no longer
  run commands as root on the host.
- High availability: the other hosts of the installation, the witness and
  the virtual IP are refused as targets, like the gateway's own host
  (ADR-0152). `BASTION_TARGET_DENY_FILE` names a file of addresses to
  refuse, read again as it changes.
- High availability: the join command the console shows fetches the
  installer of the installation's version, not the installer's `main`
  branch, and no longer holds the token. `install.sh join` asks for it on
  the terminal (or reads `BASTION_JOIN_TOKEN`) and never puts it on a
  command line, where any user of the host could read it (ADR-0144).

### Fixed
- Security: an asset could name a premium module, the HTTPS front, the
  portal's entry or a retention job, and the database gateway opened the
  connection to it. The gateways now refuse every service the stack can
  run, while it runs (`BASTION_TARGET_DENY_IF_PRESENT`, ADR-0119).
- Security: an external member could sign in to the central console
  directly, set up their authenticator app there and make an API token,
  instead of coming in through their external access portal. Once their
  organization has a portal, an external member who is an inside member
  of no organization comes in through it only: refused from inside (console,
  single sign-on, SSH gateway, API tokens, sessions already open), and
  sets up their authenticator app through the portal (ADR-0043,
  migration 0103).
- High availability with the premium modules (Enterprise Standard and
  Ultimate): `bastionos ha init` stopped the stack, the modules and their
  database job looking for a "postgres" host that a highly available
  installation does not run. Their databases are now on the shared
  PostgreSQL, over TLS (`compose.ha-hosts-modules.yaml`, added by
  `bastionos` when the modules run, and now in the deployment bundle:
  a check in CI keeps every Compose file of `bastionos` in it).
- Installer and `bastionos`: behind an HTTP proxy, the signature check of
  the images failed (cosign's container had no proxy), so the install,
  `bastionos upgrade` and `bastionos apply` stopped. cosign now goes out
  through the proxy of the shell, or else the Docker daemon's, on the
  host's network and with the host's certificate authorities.

## [1.6.0] - 2026-12-18

High availability installed from the console, API tokens, sign-in rules,
the BastionOS client, complete native RDP, broadcast input in the terminal,
CSV and encrypted exports of the inventory, site gateways through the
external access portals, and a lighter console with a readable audit.
Migrations 0096 to 0102, applied at the upgrade.

### Added
- Broadcast input in the terminal space (ADR-0148, Community): from the
  menu of a tab (right-click), what is typed in one SSH or Telnet terminal
  also goes to up to three others, shown side by side. Each terminal keeps
  its own checks (command policies, reviews, recording, audit); the
  command history marks the lines typed in a broadcast and lists them
  together. Migration 0102.
- High availability as the editions say (ADR-0143): with several
  instances of a service, Enterprise Ultimate serves with all of them
  (active/active); Enterprise Standard keeps one active and the others on
  standby, alive but not ready, which take over when it stops
  (active/passive); Enterprise Basic and a lapsed license serve with one,
  as Community. An instance that must stop serving lets its open sessions
  end first. `BASTION_NODE` keeps the services of one machine active or on
  standby together, and a guide sets up two hosts behind a virtual IP with
  keepalived and HAProxy (docs/deployment/HA-TWO-HOSTS.md).
- Adding a host from the console (ADR-0144, Enterprise Standard): the page
  Installation > High availability lists the hosts and makes a command to
  paste on the new one; both show the same six-digit code, an
  administrator accepts, and the new host receives the installation's
  shared files and starts on standby, without copying `.secrets` by hand.
- The virtual IP from the console (ADR-0145, Enterprise Standard): on the
  high-availability page, set the address the hosts share; a keepalived
  container on each host holds it where the control plane is active, with
  no configuration file written by hand. The page checks that the
  installation can fail over, and "Test the failover" hands the active
  role to the other host, open sessions ending normally.
- High availability with everything included (ADR-0146, Enterprise
  Standard): `bastionos ha init` on the first host, then a second host and
  a witness joined from the console, and PostgreSQL (Patroni), OpenBao and
  the recordings' storage are replicated across them. Losing any one
  machine keeps the installation serving; a machine that comes back
  rejoins on standby by itself.
- Active/active across two hosts (ADR-0147, Enterprise Ultimate): with
  everything included, HAProxy on the virtual IP spreads users over both
  hosts, keeps the client's address for the access rules and the audit
  (PROXY protocol), and live views reach a session held by the other host.
  With Standard it sends everything to the active host.
- Site gateways through the external access portals (ADR-0142,
  Enterprise Basic): a site gateway can link to a portal's public name on
  443 instead of the central BastionOS, and the central relay entry passes
  the link on over the connection it already holds to the portal
  (`BASTION_ENTRY_CONNECTOR_GATEWAY`). With portals for external users and
  site gateways, the central BastionOS needs no inbound port. The portal
  reads nothing of the link; the token and host key are checked centrally
  as before. A site gateway may list several addresses
  (`BASTION_CONNECTOR_GATEWAY`), and moves to the next when one is down.
  Direct links on 443 and 8022 keep working.
- API tokens (ADR-0141, every edition): Settings > API tokens makes tokens
  (`Authorization: Bearer bos_…`) for scripts and tools, with all of the
  user's rights, ready-made rights for a precise task (read only, read or
  manage the inventory, read the audit, manage users and groups, manage
  access rules, monitoring) or rights ticked one by one, for all of the
  user's organizations or one, for 7 to 365 days. A token never goes
  beyond its user's rights, is shown once, is audited, and ends when
  revoked, when its user is disabled or when their password is set
  again. User administrators see and revoke every token. Migration 0101.
- Approval workflows drawn as a flow (Access Workflow, Enterprise
  Standard; premium ADR-0012): a visual designer with approval, condition,
  copy, grant and refusal nodes. Conditions read the requested duration,
  actions, account protocol, requester groups, target and time window;
  approvals can escalate after a delay; edits are saved as drafts and
  published as numbered versions; a dry run shows the path a made-up
  request would follow. Existing workflows become version 1, unchanged.
- Help texts of the approval pages moved behind a small « i ».
- BastionOS client (ADR-0130, Community): an application for Windows,
  macOS and Linux that shows the console in its own window and opens
  accounts in the user's own programs (PuTTY, OpenSSH, WinSCP, FileZilla,
  mstsc, FreeRDP, Remmina, DBeaver, psql, mysql, sqlcmd, redis-cli or any
  other), through the bastion, without a password to type. *My access*
  offers *My terminal*, *My file client*, *My RDP client* and *My
  database client*. Launch codes (single use, 60 seconds, migration 0096)
  carried by `bastionos://` links; the client accepts only the bastions
  of its settings and asks before a link that came from a browser.
  Installers built and published with each release, Windows installers
  signed through SignPath once it is set up.
- The SSH gateway accepts a native ticket of the console as the login
  name (modes ssh and sftp): no password nor second factor asked, decided
  for the console session that asked for it.
- Usage report (ADR-0133, Enterprise): once a day the control plane sends
  the Control Center its license and three counts (privileged users,
  assets, organizations), nothing else; background task *Usage report*.
  Community sends nothing. Off with `BASTION_USAGE_REPORT=false`, and by
  default without Internet access, where `bastionos usage export` writes
  the report for an upload in the customer portal.
- Site connectors on port 443 and through a site's proxy (ADR-0134,
  Enterprise Basic): the console's HTTPS front passes the links that ask
  for `bastionos-connector/1` to the gateway (`BASTION_TLS_CONNECTORS`,
  gateway listener `BASTION_SSH_CONNECTOR_PROXIED_ADDR` behind a PROXY
  header), so a site dials the console's name on 443 and checks its
  public certificate; the connector goes through an HTTP proxy with
  CONNECT (`BASTION_CONNECTOR_PROXY`, or `HTTPS_PROXY`/`NO_PROXY`, Basic
  authentication). Port 8022 keeps working.
- Native RDP clients (ADR-0135, Community): text clipboard and a
  `BastionOS` exchange drive between the user's computer and the desktop,
  each allowed by the access's upload and download rights and audited as a
  transfer (size and SHA-256). New `.rdp` files ask for both.
- RDP certificate check per asset: trusted on first use (as before), a
  fingerprint given beforehand, or a certificate authority (the asset's or
  the system's), renewals then accepted and audited. Migration 0097.
- Sign-in rules (ADR-0137, Community): from which networks, at which
  hours and with which client (console, SSH) users may sign in to
  BastionOS; each rule allows, denies, or holds the sign-in until a
  reviewer confirms it (*Sign-ins to confirm*, waiting page, the SSH
  client waits too). A change that would lock out its author is refused;
  `BASTION_SIGN_IN_RULES=off` ignores the rules as a last resort.
  Migration 0098.
- Rotation of Windows and database passwords (ADR-0139): Windows accounts
  by a PowerShell script over OpenSSH for Windows (manual, scheduled and
  push of local accounts); PostgreSQL, MySQL, MariaDB and MongoDB accounts,
  and SQL Server in the Enterprise build, by the database gateway on a
  Secrets Autopilot schedule (`BASTION_DB_ROTATION_WORKERS`, 2 by
  default). Schedules choose their systems: Linux/Unix, Windows,
  databases; existing schedules keep Linux/Unix only.
- Confirmation at each connection to an asset (ADR-0138, Community): an
  allow access policy may ask one of its reviewers to confirm each
  connection; the console follows the wait, the SSH gateway holds the
  client, *Connections to confirm* lists assets and sign-ins. Migration
  0099.

- Assets as CSV (every edition): Console > Assets exports the assets of
  the organization and imports a file of up to 2,000 lines, with a dry
  run that says what each line would do; existing assets are changed only
  when asked. Imports and exports are audited.
- Encrypted export of the accounts with their secrets (ADR-0132, every
  edition): a CSV encrypted with a passphrase (OpenPGP, AES-256), opened
  with `gpg -d` or Kleopatra, for whoever holds `secrets:export`. Each
  export asks again for the second factor and only a session of the
  console exports, never an API token. The export and the accounts it
  holds are audited; the passphrase is never kept.
- Recorded sessions as MP4 video (ADR-0136, Compliance Center,
  Enterprise Ultimate): a recording is rendered to an H.264 file with its
  fingerprint, for an auditor without access to BastionOS.
- Network scan and discovery of local accounts (ADR-0140,
  Infrastructure Discovery, Enterprise Standard): a scan of an address
  range proposes the machines found as assets, and a scan over SSH lists
  the local accounts of an asset, flags the privileged ones and
  recognises those already managed.

### Changed
- The terminal space is a page of its own: without the menu on the left
  nor the page title, the terminals take the whole window; the session
  panel on the right opens on demand.
- Renamed in the console and the documentation: the site connector is now the
  **Site gateway** (*Passerelle de site*) and the access relay the **External
  access portal** (*Portail des externes*). API paths, programs, images and
  `BASTION_CONNECTOR_*` / `BASTION_RELAY_*` variables do not change.

### Security
- A client in a private address range (internal network, VPN, Docker's
  NAT) could choose the address BastionOS saw it with, by sending its own
  `X-Forwarded-For`: sign-in rules by network were bypassed, the sign-in
  limit per address was avoided and the audit recorded the forged address.
  The control plane trusted every private range by default. It now trusts
  only the stack's own services, by name (the console, the HTTPS front,
  the relay entry), and `BASTION_TRUSTED_PROXIES` accepts host names and
  single addresses besides CIDRs. **Behind your own reverse proxy**
  (`BASTION_TLS_MODE=proxy`), add its address to `.env`, for example
  `BASTION_TRUSTED_PROXIES=192.0.2.10`: until then every user is seen with
  the proxy's address (audit, sign-in rules, the shared sign-in limit).
  The value now adds to the stack's services instead of replacing them;
  remove the private ranges from it if you had copied the old default.
- API tokens (ADR-0141) no longer lead to an account that holds more than
  the token. Setting a member's password is closed to tokens, and a token
  gives a role (binding, member of a group that holds roles, permissions of
  a custom role) only when it holds every permission of that role: never
  `org_admin`, never the export of secrets. Before, a `full` token could
  make an administrator and set their password, and the
  `identities_manage` token of an installation administrator could reset
  the password of any organization's administrator. These calls now answer
  `403 BROWSER_SESSION_REQUIRED`; the console is unchanged.
- API tokens (ADR-0141): a token no longer writes an access policy that
  applies to its own user, named directly or through one of their groups
  (create, replace, delete), and no longer replaces or removes the secret
  of an account or of a reusable account; it still stores the first
  secret. Both answer `403 BROWSER_SESSION_REQUIRED` and stay open to a
  session of the console.
- Enterprise, Access Workflow: a path without an approval no longer grants
  the access to a requester who may configure approval workflows or who
  published the version applied; the request is refused
  (`NOT_REQUESTABLE`) and the dry run shows it refused. Other requesters
  keep the automatic grant.
- Enterprise, Infrastructure Discovery: a network scan no longer reaches
  BastionOS itself. The addresses of the database, the control plane, the
  module's own networks and the stack's services are refused when the
  source is saved (a range made only of them) and skipped at scan time
  (`BASTION_TARGET_DENY`, `BASTION_TARGET_DENY_HOST` as for the gateways).
  The customer's private networks stay scannable.

### Fixed
- High availability, active/passive (ADR-0149): "Test the failover" no
  longer cuts the sessions open on the machine that gives up its role.
  Its control plane serves the gateways of that machine until their
  sessions end, then goes on standby. Behind HAProxy the virtual IP no
  longer moves with the active role: it stays on a host whose HAProxy
  answers, which sends new connections to the host that serves.
- High availability: a gateway that stepped down opens its ports again
  when its machine becomes the active one again before its sessions
  ended. It drained until then with its ports closed, so that the next
  failure left no host to go to.
- High availability, active/active (ADR-0149, Enterprise): a site gateway
  linked through the virtual IP spreads its links over both hosts. Its
  links all reached the same host, and sessions that went through the
  other one found no link to the site.
- Native RDP (ADR-0135): the SSH gateway no longer stops when a desktop
  has no pointer image yet. A session opened with a native client could
  stop the gateway right after the desktop appeared, which cut every
  session it carried.
- Compose: PostgreSQL is reported healthy only once it accepts TCP
  connections (`pg_isready -h 127.0.0.1`). On a first start the image
  runs a temporary server on the local socket only, so the database could
  be called healthy before port 5432 opened and `migrate` failed with
  "connection refused".

## [1.5.10] - 2026-12-14

Three additions. Migrations 0094 and 0095, applied at the upgrade.

### Added
- Background tasks page (ADR-0128, every edition): Console > System >
  Background tasks lists what BastionOS runs on its own (audit
  checkpoints, directory runs, lost connections, unreported rotations,
  expired command reviews, recording indexing, access end notice, module
  grant purge, update check, audit and recording retention) with the
  state, time and duration of the last run, what it handled, runs,
  failures and the last error. A task that stopped shows as late.
  Installation administrators and auditors see it
  (`GET /api/v1/system/tasks`).
- Notice before an access ends (ADR-0127, Community): a week before an
  access policy's end date, the control plane audits
  `access.policy_ending` once, with the users and groups it grants, for
  export destinations and alerts to pick up; if the end moves, it is
  announced again. "My access" shows each member "Access until <date>"
  on the accounts whose access ends within a week.

### Changed
- Console sessions that ended (sign-out, revocation, lifetime or idle
  limit) are now removed by the daily audit retention job, after the same
  duration as audit events (400 days by default), instead of being kept
  forever (ADR-0126). Sessions still named by an ad hoc run, a live view,
  a share join or a terminal ticket are kept. No new setting.

## [1.5.9] - 2026-12-13

Seven new features. Migrations 0090 to 0093, applied at the upgrade. A new
image, `bastionos/web-browser`, runs the isolated browsers of web assets.

### Added
- SSH certificates (ADR-0120, Community): an SSH account of type
  certificate holds no secret. For each connection OpenBao signs a
  throwaway Ed25519 key for that account's name only, valid 5 minutes,
  with the connection in its key ID. One authority per organization,
  created from an SSH asset's page; each server trusts it once, by a
  script BastionOS serves (`curl -fsSL https://<bastion>/api/v1/ssh-ca/<org>/setup.sh | sudo sh`,
  a block to paste without network, or an Ansible playbook), which checks
  sshd's configuration, puts it back on error and can run again. Freezes
  and a sealed OpenBao refuse before any certificate is issued. The
  bundled OpenBao mounts `bastionos-ssh`; on your own OpenBao, mount the
  SSH engine and render the control plane's policy again
  (docs/integrations/OPENBAO.md). Lab: `scripts/ssh-cert-lab.sh`.
- Import from Proxmox or VMware, in every edition: Assets > import from
  Proxmox or VMware reads the VMs and containers of a Proxmox VE cluster
  (API token) or the VMs of a vCenter or a standalone ESXi host (user and
  password), shows them with their address and platform, and creates an
  asset for each machine ticked, in a folder, zone and tags chosen. The
  credential serves the reading only and is never stored. A self-signed
  certificate is shown with its fingerprint and trusted once accepted.
  Importing a machine again updates its asset instead of adding another.
  Migration 0090 (ADR-0121). Test lab: `scripts/lab-hypervisors.sh`
  starts a simulated Proxmox cluster, vCenter and ESXi host.
- Search in session recordings (Community, ADR-0122): **Search recordings**
  in the Audit space finds every session whose terminal displayed a text
  (`rm -rf`, a table name…) or whose commands hold it, each hit with its
  moment, and **replay from here** opens the recording there. The control
  plane indexes the text of terminal recordings, existing ones included,
  in PostgreSQL (migration 0091, `pg_trgm` indexes when the extension can
  be created); secrets are redacted, retention deletes the text with the
  recording, every search is audited. `BASTION_RECORDING_SEARCH=off`
  (Helm `controlplane.recordingSearch: false`) turns it off and
  `recordings forget-text --apply` deletes the text kept. Lab:
  `scripts/lab-recording-search.sh`.
- Session sharing by link (ADR-0123): the user of an SSH or Telnet session
  invites someone without an account with a temporary link (30 minutes by
  default). The link opens in one browser only; the user lets the guest in
  from a waiting room, hands them control or not, and cuts them off at any
  time. Organizations choose whether guest links exist and whether guests
  may type (Organizations, `guest_shares`). Everything is recorded and
  audited. Migration 0090.
- Enterprise Standard (Access Workflow): access requests are told in Slack,
  Microsoft Teams, e-mail or a signed JSON webhook: approvers when a
  request waits for them, requesters when access is granted, denied or
  withdrawn at its end. A message links to the request in the console,
  which opens on it ready to approve; it never approves by itself. Channels
  are set under Access › Approval workflows › Notifications; their secrets
  are kept in OpenBao (premium ADR-0010). Requesting access offers the
  usual durations in one click (1 h, 2 h, 4 h, 8 h, 1 day).
- Enterprise Ultimate, Compliance Center: a monthly compliance report in
  PDF (English, French, German, Italian, Spanish or Portuguese): who can
  access what, unused access to remove, sessions outside working hours,
  members without a second factor, closed access reviews. Made on demand
  or on each month's first day and sent by e-mail through the
  installation's SMTP server; its SHA-256 goes to the signed audit chain.
  Console: Compliance > Monthly reports. The core gives the module who
  can access what and the connections of a month (ADR-0124, premium
  ADR-0011). No migration in the core.
- Web administration interfaces as assets (ADR-0125, Community): Proxmox,
  iDRAC and iLO, vCenter, firewalls, NAS or switches open in the console in
  a browser that runs on the bastion's side, already signed in with the
  account's password from OpenBao, which the user never sees. The session
  is drawn like a remote desktop and recorded. The browser reaches the
  asset's address and nothing else; a self-signed certificate is pinned on
  first use. New platform and protocol `web`, web settings on the asset
  page (page, sign-in by form, HTTP authentication or none), new image
  `bastionos/web-browser` (Compose service `web-browser`, Helm
  `webBrowser.enabled`). Migration 0093. Test lab: `scripts/lab-web.sh`.

## [1.5.8] - 2026-12-11

Fixes found by the full test of 1.5.7. No migration.

### Changed
- Panic mode: a connection to a frozen asset now says that the asset is
  frozen, in the console (the terminal or the database token is refused at
  once with `ASSET_FROZEN`) and at every gateway, instead of a plain
  "Access denied". A frozen user, organization or installation still gets
  "Access denied" only, so a suspect account is not warned (ADR-0046).
- Enterprise: an audit export destination or an SMS gateway refused
  because its address is a service of BastionOS itself (or link-local) now
  says so in the error, instead of only listing the URL rules.

### Fixed
- Compose: the audit and recording retention services start again after
  Docker or the host restarts. They were `restart: on-failure` and end
  with status 0 when Docker stops them, so after a clean reboot the daily
  purges stopped without a word until the next `bastionos apply`. They are
  `unless-stopped`, like the other services.
- Tests: the HA drill "machine restarted" starts the containers again when
  the first start fails (guacd shares the network of its gateway), and the
  end-to-end bench recreates its targets with fresh volumes.

## [1.5.7] - 2026-12-11

The fixes of 1.5.6, published: 1.5.6 was tagged but never published,
its images could not be signed (the public Sigstore log refused the
signatures). Nothing else changes in BastionOS; read 1.5.6 below for what
it brings. No migration.

### Changed
- CI: an image already signed is skipped when a publish is run again, and
  a refused signature is tried again with a growing wait.

## [1.5.6] - 2026-12-11

Security fixes from the penetration tests and the full test of 2026-12-10.
No migration. Things that behave differently:

- No account is locked any more after failed sign-ins: each failure is
  answered more slowly instead.
- The SSH gateway no longer offers SHA-1, the NIST curves or 2048-bit
  Diffie-Hellman: very old SSH clients (before OpenSSH 7.4 or PuTTY 0.68)
  can no longer connect.
- Linux and Unix assets accept VNC.

### Security
- Go 1.27.5 and golang.org/x/net 0.64.0 (GO-2026-7052: excessive CPU in
  the HTTP/2 reverse proxy when forwarding many trailers, reachable through
  the Kubernetes proxy and the SQL workbench of the database gateway).
- SQL workbench, data masking: while a masking policy applies, a statement
  that creates or changes stored code (a function, procedure, trigger,
  rule, event, aggregate, package or type body) is refused. Its body was
  not read, and calling the function returned the masked column in clear.
  A function already in the database can still do so: give the masked
  account no right to execute the application's functions (ADR-0108).
- Target address guard (ADR-0119): with Compose, a gateway no longer
  connects to the console's web server, to the other gateway, to its own
  addresses or to the Docker host through the bridge: they joined
  `BASTION_TARGET_DENY`, and `BASTION_TARGET_DENY_HOST=true` refuses the
  gateway's own addresses and its default route's gateway. An asset
  pointed at one of them now fails with `target_address_refused`.
- A database client or the SQL workbench whose asset's address the guard
  refuses is told so ("BastionOS does not connect to the address of this
  asset… Ask an administrator to correct the asset's address"), instead of
  "BastionOS cannot reach the database now. Try again later."
- The SSH gateway limits connections that have not signed in yet: at most
  10 at a time and 20 new ones per second per source address (IPv6 per
  /64), 30 seconds to finish the key exchange and 3 minutes to sign
  in. A single source can no longer tie up the CPU with key exchanges
  (DHEat) or hold thousands of idle connections. Refusals are logged once
  per source and minute, with their count.
- The database gateway and the native RDP listener limit connections that
  have not signed in yet per source too (32 at a time for the database
  gateway, which clients often open several at once, 10 for RDP), with
  the same rate and logging. Kubernetes is left out. The limiter moves to
  `libs/go/platform/preauth`, shared by the gateways.
- No more account lockout: no number of wrong passwords or second-factor
  codes locks an account, so nobody can lock a known account out. Each
  failure is answered a little later than the previous one instead
  (0.5 s more, at most 5 s), counted per username for passwords, whether
  or not the account exists, and per user for codes, so a new session
  opened with the password does not start the codes' count again. A lock
  left by an earlier version no longer applies.
- The console limits the WebSockets of web terminals and of the SQL
  workbench per client address: 10 a second (burst 40) and 100 open at
  once, answered 429 beyond. One client could make the gateway and the
  control plane check 1,000 tickets a second.
- Enterprise: an audit export destination or an SMS gateway can no longer
  be a service of the BastionOS stack itself (its database, OpenBao, cache,
  message bus, object storage, gateways, console or modules, and
  `BASTION_TARGET_DENY`): refused when saved, and by address when a
  connection is opened.
- SSH gateway: SHA-1 (`diffie-hellman-group14-sha1`, `hmac-sha1`,
  `hmac-sha1-96`), the MACs without `-etm`,
  `diffie-hellman-group14-sha256` and the NIST curves
  (`ecdh-sha2-nistp256`, `-nistp384`, `-nistp521`) are no longer offered. Every SSH client
  of the last ten years (OpenSSH 7.4, PuTTY 0.68, WinSCP) connects with
  `curve25519-sha256` or `mlkem768x25519-sha256` and an AEAD cipher.

### Fixed
- Behind an existing reverse proxy (`BASTION_TLS_MODE=proxy`), the control
  plane now takes the user's address from `X-Forwarded-For`, as with the
  built-in HTTPS front. Until now every user appeared with the address of
  the console's container: in the audit, in source-network rules, and in
  the sign-in limit of 20 failures a minute, which one client could then
  exhaust for everyone. `BASTION_TRUSTED_PROXIES` in `.env` narrows the
  trusted ranges; the reverse proxy must overwrite `X-Forwarded-For` with
  the client's address (examples in the documentation).

### Changed
- The Linux and Unix platforms accept VNC (port 5900), like macOS: a Linux
  desktop is reached through the console without choosing macOS.
- `scripts/demo-sso.sh` recreates the control plane with the Compose files
  the stack was started with, so an Enterprise stack stays Enterprise.

## [1.5.5] - 2026-12-10

No migration, nothing changes in how BastionOS runs.

### Changed
- The console's help texts are shorter, in French and English: page
  introductions, field hints and subtitles say what is needed and keep
  every security warning.
- Code comments that only repeated a name are gone; out-of-date package
  documentation is fixed.

## [1.5.4] - 2026-12-09

Documentation and repository only: no migration, nothing changes in how
BastionOS runs.

### Changed
- The README shows the product: a short recording of an SSH session where
  a command is refused, screenshots of the SQL workbench and the command
  log, and a comparison with JumpServer and Teleport.
- Each version published in `bastionos-community` gets its GitHub release,
  with its notes from this file and the install commands.
- Issue forms for bug reports and feature requests; blank issues are
  closed, and a vulnerability goes to private reporting.
- The Community images name `bastionos-community` as their source, so the
  public repository lists them under Packages.
- CI: the SBOM artifact is kept a week, and a full artifact quota no
  longer fails the build.

## [1.5.3] - 2026-12-04

Security fixes from the internal penetration test of 2026-12-04. Two
migrations (0088: audit events cannot be updated, even by the database
owner; 0089: the asset cap is checked in the transaction that adds the
asset). Things that behave differently:

- A backup taken before 1.5.3 is only restored with
  `--allow-unauthenticated`; take a new backup after the upgrade.
- An asset can no longer point at the bastion's own loopback, link-local
  addresses or Compose services (`BASTION_TARGET_DENY`).
- A PostgreSQL client that sends the `options` startup parameter
  (`PGOPTIONS`) is refused: use `SET` after connecting.
- While a masking policy applies, the SQL workbench shows a database
  error's code, not its message.
- A session ends when the access that allowed it is withdrawn (checked
  every 30 seconds).

### Security

- An SVG logo or favicon is checked against an allow-list with an XML
  parser, entities and CSS escapes decoded, instead of a text filter that
  an entity-encoded `javascript:` in `<set>`/`<animate>` or a CSS escape
  in `@import`/`url()` got past. Animations, `<style>`, `<use>`, DTDs,
  event handlers, `xml:base` and unknown elements are refused; references
  stay inside the document or to an embedded PNG, JPEG or WebP image.
- The console's nginx sends every security header (CSP, X-Frame-Options,
  Referrer-Policy, Permissions-Policy) on `/` and `/assets/` too: a
  location's own `add_header` had dropped the server's.
- `controlplane admin set-password` makes a new break-glass account an
  administrator of the installation's organization only on a fresh
  installation, as migration 0087 does: `main`, active, the only active
  organization besides the system one, with no member and no role binding
  yet. It gave the role on the oldest active organization, which could be
  a customer's when `main` was disabled or the installation held several.
- Data masking: a statement that reads a whole row as one value
  (`SELECT row_to_json(c) FROM customers c`, `SELECT c FROM customers c`,
  `ROW(c.*)`, `JSON_OBJECT(*)`, `FOR JSON`…) returned masked columns in
  clear in the SQL workbench, and so did columns renamed by position
  (`FROM customers AS s(a, b, c, d)`, `WITH s(a, b, c, d) AS (SELECT *
  …)`), and values kept in a user or session variable (`SELECT @x :=
  card_number …` then `SELECT @x`, `INTO @x`, `SELECT @x = …`,
  `set_config`). All are now refused while a masking policy applies.
- Data masking: the message of a database error could quote a masked
  value in clear in the SQL workbench (`SELECT CAST(card_number AS int)
  FROM customers` answers `invalid input syntax for type integer:
  "4111…"`), in a query and in an export. While a masking policy applies
  to the account, the workbench no longer relays what the server says of
  a failed statement, only its error code (SQLSTATE or error number),
  whether or not the statement names a masked column.
- Access relay: a request that came through a relay now reaches the API's
  closed list and nothing else on the public listener. Handlers registered
  beside the API (health, version, an Enterprise build's SCIM endpoint)
  were served to it (ADR-0043).
- Sign-in attempts are limited per IPv6 /64 instead of per address, and a
  full limiter drops its oldest entries instead of all of them.
- A relay's report of a user's address with an IPv6 zone, or of a relay ID
  that is not an identifier, is refused.
- `deploy/relay/compose.yaml`: `BASTION_RELAY_LINK_BIND` chooses the
  interface the link port is published on, and the file says how to let
  only the relay entry in.
- Resetting a user's password, resetting their second factor or disabling
  the user now revokes their database connection tokens (`bdt_`, valid up
  to 24 hours) and deletes their unredeemed terminal tickets, in the same
  transaction as their console sessions. A token minted from a stolen
  session kept opening database connections after the password reset. The
  audit event counts what was revoked (`database_tokens_revoked`,
  `terminal_tickets_revoked`). No migration.
- The sign-in rate limit counts an IPv6 client by its /64 instead of the
  full address: a client rotating addresses inside its own prefix was
  never limited. IPv4 is unchanged and the audit keeps the full address.
  When its table of 100,000 addresses is full, the limiter drops the
  expired counters, then the ones with the fewest attempts, instead of all
  of them. A counter at the limit is never dropped before it expires: a
  limited client can no longer spray addresses (cheap in IPv6) to have its
  own counter dropped and start again. If every counter left is at the
  limit, a new address is no longer refused outright, which let a spray
  of 100,000 addresses block every sign-in for a minute: until counters
  expire it is counted with its network (IPv4 /24, IPv6 /48) at 20 times
  the limit, in a table of 4,096 networks, and past that against a limit
  of 1,000 times the per-address one shared by all new addresses.
  Addresses already counted keep their counters.
- Removing a member from an organization now revokes their database
  connection tokens of that organization and deletes their unredeemed
  terminal tickets there, in the same transaction. A token outlived the
  removal and worked again if the user was made a member again before it
  expired. The `member.remove` audit event counts what was revoked.
- **Licence state on every edition-gated call** (CVSS 4.3, 6.5 with many
  organizations). The edition gate runs before the permission check and
  computed the whole licence state each time: one transaction per
  organization, twice, then a lock and a write on the single licence row.
  A member with no role could saturate the database with refused calls.
  The gate now reuses its answer for 15 seconds (concurrent calls share one
  computation; an import or a removal takes effect at once, a feature
  closes at most 15 seconds late after expiry), the licence row is locked
  and written only when an overage starts or ends or the clock advanced by
  more than a minute, and assets are counted in one query. Asset admission
  and the reported licence state stay exact.
- Adding an asset checks the edition's asset cap in the transaction that
  adds it: concurrent `POST /orgs/{id}/assets` no longer exhaust the
  database connection pool (which blocked the control plane for every
  organization, Community included), and concurrent additions can no
  longer pass the cap's grace ceiling together. Migration 0089.
- **Audit chain: schema and time columns** (CVSS 4.9). Verification now
  refuses an event whose `schema` or `time` column differs from its signed
  envelope, retention picks the events to purge by the envelope's time, and
  migration 0088 refuses every `UPDATE` of `audit_events`: a database owner
  could backdate recent events, which then left searches and were purged
  as expired while the chain still verified.
- An asset's address can no longer point a gateway at its own loopback, at
  link-local addresses (cloud metadata services), or at the BastionOS
  stack's own services (ADR-0119): such addresses are refused when an
  asset is saved and again when a gateway connects, on the IP address
  actually reached. Private ranges stay ordinary targets. New gateway
  settings: `BASTION_TARGET_DENY`, `BASTION_TARGET_ALLOW_LOOPBACK`.
- OWASP ASVS 5.0 gaps closed: MFA recovery codes carry 120 bits (codes
  already issued stay valid); refused API requests (403) are logged
  (`authorization denied`); signing out clears the browser's cache
  (`Clear-Site-Data`) and the console forgets the assets and accounts
  opened last; the Compose HTTPS front accepts only AEAD suites in
  TLS 1.2; SECURITY.md states the delays for vulnerable dependencies; new
  [cryptographic inventory](docs/security/CRYPTO-INVENTORY.md).
- **PostgreSQL gateway**: frontend messages the gateway does not model are no longer relayed to the server unchecked and unrecorded. A FunctionCall (fast-path, a function run by its OID) is refused with SQLSTATE `0A000` and recorded, the data of a `COPY ... FROM STDIN` is recorded as a byte and message count (never its rows), and any other message type ends the session (`protocol_violation`).
- **PostgreSQL gateway**: the `options` startup parameter is no longer relayed to the server, where `options=-c role=...` (or `search_path`, `session_authorization`, any setting) applied session settings with no command policy and no record. A connection that carries it is refused (SQLSTATE `28000`): use `SET` after connecting, which is checked and recorded. Only `application_name`, `client_encoding`, `DateStyle`, `TimeZone` and `extra_float_digits` reach the server; every other startup parameter is dropped.
- **SSH command policies: a line typed without echo** is now checked.
  After `stty -echo`, the terminal displayed nothing, so no policy was
  applied and a denied command ran. The line is checked as typed against
  the deny and review rules; a refused line is recorded as `(line typed
  without echo)` with its policy, never with its text, which may be a
  password. Limits: [COMMAND-POLICIES.md](docs/features/COMMAND-POLICIES.md).
- **A session ends with the access that allowed it.** A connection opened
  under a time-bound policy or a module grant (an approved access request)
  kept its full lifetime (8 h by default) after the policy's end or the
  grant's revocation. A connection now expires no later than the earliest
  `valid_until` of the policies that allow it, and its gateway's heartbeat
  ends it: at once (5 s) when one of those policies is deleted, disabled
  or ended, and within 30 s when the decision would no longer allow it
  (a policy turned into a deny or narrowed, a new deny, a user disabled
  or taken out of a group).
- A slow or unreachable OpenBao no longer freezes the control plane. Opening
  a session (secret and rotation checkout) held a database connection for
  the whole vault call, up to 30 s, so as many concurrent session opens as
  the pool has connections (10 by default) stalled sign-in, audit and the
  rest of the API. The checkout now calls the vault outside any
  transaction and re-validates the secret reference afterwards; vault calls
  made while serving a request have a 5 s deadline; the transactions that
  still write a secret under a row lock are limited to half the pool.
- `scripts/compose-restore.sh` (and `bastionos restore`) no longer trusts
  a backup directory that somebody else could write. The backup now holds
  `MANIFEST.gpg`, the SHA-256 of every file encrypted with the backup's
  passphrase; the restore decrypts it first, checks every file against
  it, and refuses a file that differs or is not listed. A clear
  `secrets.tar` is refused, and so is a `.gpg` file that was not
  encrypted with the passphrase. The secrets are installed only from an
  archive that passed these checks, as plain files written anew (600 or
  644; no link, no setuid bit), never over a file that differs, and are
  removed again when the "data must be empty" checks fail. `postgres-roles.sql` is refused when it holds
  anything else than the role statements `pg_dumpall` writes, and is run
  with `psql -X -v ON_ERROR_STOP=1`.

  **Backups taken before this version** have no `MANIFEST.gpg`: restore
  them with `--allow-unauthenticated` (and `--allow-plain-secrets` for a
  clear `secrets.tar`), only if they stayed where only you can write, and
  take a new backup afterwards
  ([BACKUP-RESTORE](docs/deployment/BACKUP-RESTORE.md)).
- CI: no secret on a command line or in a container's configuration any
  more. The token that pushes the public snapshot goes to git in its
  environment (`GIT_CONFIG_*`) instead of `git -c`, where every process of
  the runner read it in `/proc/<pid>/cmdline`; the OIDC token that signs
  the images is fetched by the step and handed to cosign as a 0600 file
  mounted read-only, instead of `docker run -e`, where `docker inspect`
  showed it to any job on the same daemon. The signing identity does not
  change.
- `scripts/public-snapshot.sh` refuses a snapshot whose workflows still
  name the runner label `bastionos-local`, not only `self-hosted`.
- Installer and `bastionos`: no version is exempt from the image signature
  check any more. 1.0.0 passed with a warning; no 1.0.0 image is published,
  so the exemption only served whoever could write that tag.

## [1.5.2] - 2026-12-03

License and image metadata only: no migration, nothing changes in how BastionOS runs.

### Licensing

- BastionOS Community is open source under the GNU Affero General Public
  License v3 (`AGPL-3.0-only`, ADR-0118), in place of the Business Source
  License 1.1 of 1.3.0 to 1.5.1: no Additional Use Grant, no Change Date.
  The Enterprise editions stay under a commercial license. The CLA moves
  to version 1.1 (it names the AGPL), and the console's License page links
  to the source.

### Fixed

- `bastionos` finds Docker Compose when it is installed for the user only
  (`~/.docker/cli-plugins`, as with rootless Docker): it stopped with
  "Docker Compose v2 is required" since it keeps its registry login in its
  own Docker configuration.

### Release

- The published images no longer carry BuildKit provenance and SBOM
  attestations; they stay signed with cosign.

## [1.5.1] - 2026-12-02

Documentation only: no migration, nothing changes in the product.

### Changed
- The engineering rules are in
  [docs/ENGINEERING-RULES.md](docs/ENGINEERING-RULES.md); the ADR status
  lines give the date of acceptance.

## [1.5.0] - 2026-12-01

The premium modules come with the Enterprise archive. One migration
(0087), applied by `bastionos upgrade`.

### Added
- **The premium modules reach Enterprise customers** (ADR-0117). The signed
  Enterprise archive now holds the six premium modules (Access Workflow,
  Secrets Autopilot, Infrastructure Discovery, Compliance Center,
  Operations & HA, Security Intelligence). `bastionos upgrade --edition
  enterprise`, `bastionos upgrade` and `bastionos apply` start the modules
  the imported license names, and only those; no registry access is
  needed. After importing a new license in the console, run `bastionos
  apply`.
- `bastionos backup` saves the premium modules' databases too, and
  `bastionos restore` puts them back.

### Changed
- `bastionos install` no longer asks about premium modules (they come
  with the Enterprise archive); its summary tells how to switch to
  Enterprise.

### Fixed
- A fresh installation opened the console on the organization `main`, of
  which its first administrator was not a member ("Mes accès" said so). The
  first administrator now administers `main` as well; migration 0087 does the
  same for installations made before, as long as nobody uses `main` yet. The
  console opens an organization the user belongs to before one they only see
  as an installation administrator.

## [1.4.1] - 2026-11-30

Security fixes from the internal penetration test of 30 November
([report](docs/security/PENTEST-2026-11-30.md)). One migration (0086),
applied by `bastionos upgrade`.

### Security

- **Data masking: aliases and unicode identifiers** (PT3-DB-01, W5-DB-01).
  A keyword used as an alias (`SELECT 1 minus, card_number x`) ended the
  select list early, and a PostgreSQL unicode identifier with an alias
  (`U&"\0063ard_number" AS x`) was not recognised: the columns came back
  unmasked, CSV export included. On SQL Server, a statement split over two
  lines is now judged as one (PT3-GWENTERPRISE-01).
- **A disable by an administrator holds** (PT3-DIRSYNC-01,
  W3-REGREACTIVATE-01/02). Directory synchronization, and SCIM in
  Enterprise, no longer enable again a user an administrator disabled
  (migration 0086).
- **Command policies** (PT3-SSH-01, PT3-SSH-02). An unclosed bracketed
  paste sent by the client no longer turns off checks and records toward
  a target without bracketed paste. A line typed before the target
  answered the previous Enter, or while a command ran in bash, is checked
  and recorded.
- **MySQL gateway** (PT3-DBWIRE-01): protocol commands beyond plain
  statements are no longer relayed unchecked: `COM_FIELD_LIST` is checked
  and recorded as `SHOW COLUMNS`, harmless ones (ping, statistics…) pass,
  the others (`COM_PROCESS_KILL`…) are refused.
- **Image signatures tied to the version** (W4-WEBINSTALL-01): the
  installer and `bastionos` accept an image only if its signature names
  the version being installed.
- **SQL workbench CSV export** (W3-WORKBENCH-01): the header row is
  neutralised like the cells.
- **API answers not cached by the browser** (W5-WEB-01): every API answer
  carries `Cache-Control: no-store`.
- Hardenings: branding SVG event handlers, `.secrets/` at 0700 on a
  manual Compose install.

### Fixed

- **An upgrade no longer stops on an unhealthy gateway.** When an upgrade
  recreated the control plane and a gateway together, the previous
  gateway could not give its instance lease back, and the new one waited
  up to a minute for it: `bastionos upgrade` could end with "the stack did
  not become healthy" while the gateway came up a few seconds later. The
  gateways now have a 90-second start period (Compose and Helm).
- `compose.relay.yaml` and `compose.relay-local.yaml` parse again.

## [1.4.0] - 2026-11-30

### Console

- **One tree for every access in the terminal space.** SSH, Telnet,
  desktops (RDP, VNC), databases, Redis, MongoDB and Kubernetes sit in the
  same tree, each with the icon of its kind. The connection window offers
  the modes the asset has, and each opened asset gets its own tab at the
  top of the terminal area: desktops and the SQL workbench open there
  like shells and fit in the panes. « Mes accès », Databases and Desktops
  open the terminal space; `/desktops/open` and `/sql` still work.

### Organizations

- **Organizations beyond the first are read-only in Community**
  (ADR-0116). An installation that holds several organizations (made under
  an Enterprise license, then run by Community images or with the license
  ended) keeps the system organization and its first organization fully
  usable; the others stay readable and reachable but refuse new
  configuration (assets, accounts, members, groups, policies:
  `EDITION_REQUIRED`, `multi-org`). Connecting with what exists, ending
  access, the secrets of existing accounts and LDAP and Active Directory
  stay possible: access is never cut. Disabling the first organization
  makes the next one usable. An Enterprise Standard license opens them all
  again.

### Directories

- A directory can be deleted from the console even after it has
  synchronized (ADR-0115). One that never ran is removed; one that ran is
  retired: it leaves the list and frees its name, its run history stays,
  its active users are disabled (never deleted), its groups stay without
  the members it brought. Added again with the same settings, it takes
  its users and groups back by their immutable identifier. The console
  says beforehand how many users deletion disables.

### Security

- SQL workbench export from MySQL or MariaDB: a quote in a table or schema
  name is now doubled instead of escaped by a backslash, so the
  information_schema queries of an export stay one literal on a server
  running with `NO_BACKSLASH_ESCAPES` (as the console's catalog already
  did). The statements still went through the command policies.
- Dependencies: MongoDB Go driver 2.10.1, go-ntlmssp 0.1.1,
  edwards25519 1.2.0 (advisories reported by the code scanner).
- Dockerfiles: the base images are pinned by digest in the `FROM` lines
  themselves (they were through build arguments), where Dependabot
  updates them.
- Reviewed scanner findings on string-built SQL and file reads: all are
  constant fragments with bound values, quoted identifiers, or paths from
  the operator's configuration; each line says why (`#nosec`).

### Fixed

- **Upgraded from 1.1 or 1.2, an installation whose assets were in the
  system organization opened on an empty organization `main`.** Migration
  0082 (1.3.0) made `main` because no other organization existed, and the
  console opens the first organization that is not the system one; the
  assets were still there, under « System » in the organization list.
  Migration 0085 disables that `main` when the system organization holds
  assets and `main` holds no asset, member or role binding: the console
  opens the system organization again. An installation that started using
  `main` keeps it.
- `compose.ha.yaml` with `compose.enterprise.yaml`: the second control
  plane, SSH gateway and database gateway now run the Enterprise images,
  as the first ones do. They ran the Community images, which wait for the
  first instance's lease, then fail (ADR-0114): Enterprise high
  availability with Docker Compose did not start its replicas.

### Release

- Each version's Community source is committed to the
  `bastionos-community` repository under the BSL 1.1, one commit per
  version, after checks that it holds no Enterprise code, no secret and
  no development license root.

### Upgrade notes

- **From 1.1.0, name the version once:** `sudo bastionos upgrade 1.4.0`.
  The `bastionos` command of 1.1.0 reinstalls its own version when none is
  given (`BastionOS 1.1.0 → 1.1.0`); finding the latest version came with
  1.1.1. From 1.1.1 on, `sudo bastionos upgrade` alone is enough.
- **Several organizations in Community:** only the first can still be
  configured, the others keep their access but become read-only (see
  Organizations). An installation that
  needs them all keeps an Enterprise Standard license or moves to it
  before upgrading.
- Migration 0084 changes no existing row; migration 0085 may disable an
  empty `main` (see Fixed). Both run on `bastionos upgrade`.

## [1.3.0] - 2026-11-29

### Licensing

- The core's source is available under the Business Source License 1.1
  (ADR-0112): free production use, no competing product or service, no
  circumventing of the license checks; each
  version becomes Apache-2.0 four years after its release. SECURITY.md,
  CONTRIBUTING.md (with a CLA), TRADEMARKS.md and SPDX headers.
- The implementations of the Enterprise functions are no longer in the
  core (ADR-0111): single sign-on, SCIM, the RADIUS client, the audit
  export, custom roles, supervisors, remote gateways, SQL Server and
  Oracle Database are the Enterprise images'. A Community build refuses
  them (`EDITION_REQUIRED`) whatever the license, and keeps what exists
  readable.
- A fresh installation has its organization from the start (`main`,
  migration 0082; rename it in the console). Creating more organizations
  is the Enterprise build's (Standard, ADR-0113): a Community build refuses
  it whatever the license.
- Community runs one instance of each service (ADR-0114): the control
  plane and each gateway hold a lease while they serve, and a second
  instance waits for it two minutes, then fails. Several replicas are the
  Enterprise images'. The Helm chart has one replica of each service by
  default. **Upgrade note:** a Community installation with
  `compose.ha.yaml` or Helm replicas above 1 keeps one instance of each;
  remove the others. Migrations 0082 and 0083 only add. The link that
  carries live views between replicas of the SSH gateway is the
  Enterprise images' too: the core keeps the two ends of a view
  (`proxy.ViewRelay`, `ServePeerView`).

### Upgrade notes

- **A Community installation running in high availability goes back to
  one instance of each service.** With `compose.ha.yaml` or Helm replicas
  above 1, the second instance of the control plane and of each gateway
  waits two minutes for the lease, then stops: only one serves. Nothing is
  lost (data, audit and recordings are in the database and the object
  store), but there is no more failover. Remove the extra instances, or,
  to keep them, move to Enterprise in place before upgrading: import an
  Enterprise license (console **License** page, or
  `controlplane license import`), then `bastionos upgrade --edition
  enterprise`. Several replicas are Enterprise Standard (active/passive)
  and Ultimate (active/active).
- A Community build no longer serves single sign-on, SCIM, RADIUS, the
  audit export, custom roles, supervisors, remote gateways, SQL Server or
  Oracle Database, even with a license: what exists stays readable.
  An installation that uses them moves to the Enterprise images the same
  way, `bastionos upgrade --edition enterprise`.
- Migrations 0082 and 0083 only add; they run on `bastionos upgrade`.

### Console and administration

- **A newer release is told in the console** (ADR-0107). Those who manage
  the license see `↑ X.Y.Z disponible` in the top bar and beside the
  control plane's version, and the License page gives the command
  `bastionos upgrade X.Y.Z`. The control plane reads the latest version
  twice a day from the public installer, with nothing about the
  installation in the request; `BASTION_UPDATE_CHECK=false` turns the
  call off, and the air-gapped installer sets it.
- `controlplane license import [FILE]` imports a license from a shell on
  the control plane, with the console's verification and audit, for an
  installation without a console session (air-gapped, test clusters).

### Dependencies

- **Dependencies brought up to date.** Bundled services: Valkey 9.2 (it
  keeps nothing on disk, so nothing to migrate), NATS 2.15.3 and OpenBao
  2.7.3. Console: react-router 8 and TanStack Query 5.108. Go:
  `golang.org/x/crypto` 0.59, `pkg/sftp` 1.13.12 and the AWS SDK.

## [1.2.0] - 2026-11-29

### Security

- **Data masking in the SQL workbench** (Community, ADR-0108). Masking
  policies name columns by pattern (`card_number`, `*iban*`, `phone*`) and
  show their values redacted, partly hidden (`************1111`), as
  `j***@example.com` or as a stable digest, to the users and on the
  accounts they name. Results and exports are masked by the gateway;
  renamed or computed columns are masked too; statements that could copy
  the values elsewhere and dynamic SQL are refused; a masked account is
  reachable from the workbench only, not from database clients. Console:
  **Access control → Data masking**. Migration 0080.

### Community (free: unlimited assets, one organization, one node)

- **Native RDP clients.** A desktop (RDP or VNC) opens in mstsc, Remmina or
  FreeRDP through the bastion: « Mes accès » downloads a `.rdp` file whose
  user name is a single-use ticket of five minutes. The account's secret
  stays in the bastion; recording, audit and policies are those of the
  browser desktop. The gateway listens on port 3389 (`BASTION_RDP_PORT`);
  `bastionos install` asks for it. ADR-0109.

### Enterprise Basic (up to 50 assets)

- **Native Oracle clients.** SQL Developer, DBeaver, JDBC thin,
  python-oracledb and go-ora reach Oracle assets through the database
  gateway, not only the SQL workbench. The console issues a connection
  token with its own service name (`bastion_…`); the client connects with
  TCPS to port 12484 (`BASTION_ORACLE_PORT`) with the token as its
  password. The account's password stays in the bastion; audit, recording
  of statements and policies are those of the other databases. Thin
  clients only (OCI and sqlplus are refused). Migration 0081. ADR-0110.

### Upgrade notes

- Two new ports are published: 3389 (native RDP) and 12484 (native Oracle,
  Enterprise Basic). Open them in the firewall if they are to be used;
  `BASTION_RDP_PORT` and `BASTION_ORACLE_PORT` in `deploy/compose/.env`
  move them, Helm `sshGateway.service.rdpPort: 0` turns RDP off.
- Migrations 0080 and 0081 only add tables and columns; they run on
  `bastionos upgrade`.

## [1.1.1] - 2026-11-27

### Installation

- **`bastionos upgrade` without a version takes the latest one.** It used
  to take the installed version again (`1.0.0 → 1.0.0`). It now reads the
  latest stable version (`BASTION_LATEST` of the public installer) and
  upgrades to it, or says "already up to date". Running the curl command
  again on an installed host does the same. A host that follows `main` or a
  build pulls it again as before; an air-gapped one names its version.
  `BASTION_LATEST_URL` replaces the address it is read from.

## [1.1.0] - 2026-11-27

### Security

- **Signed images.** Every image is signed with cosign without a key
  (GitHub Actions OIDC). The installer and `bastionos install` and
  `upgrade` check the signature of the installer image and of every
  BastionOS image before running it, and run it by digest (PT2-07). Images
  of 1.0.0 were published unsigned: they pass with a warning.
  `BASTION_SKIP_IMAGE_SIGNATURE=1` skips the check for a mirror that drops
  signatures.
- **Redis TLS by default.** The database gateway connects to Redis and
  Valkey servers with TLS by default (`BASTION_DB_REDIS_SERVER_TLS=require`,
  Helm `dbGateway.redisServerTLS`), so that the account's password never
  crosses a link in clear unless chosen (PT2-04). **Upgrade note:** a
  server without TLS is now refused; set the variable to `off` in
  `deploy/compose/.env` (then `bastionos apply`) to keep it, or enable TLS
  on the server and prefer `verify-full`.

### Licensing

- **Production root key.** The root of the key ceremony of 2026-11-27
  (`root-2026`) is compiled in: trust registries signed by it verify, so
  licenses issued by the Control Center (control.bastion-os.com) unlock the
  Enterprise editions. 1.0.0 knows no root and stays Community.
- **A ceiling during the grace.** Over the edition's asset cap, the 7 days
  of grace now accept additions up to the cap and a fifth more (Basic 60,
  Standard 600), then refuse them at once; nothing that exists is cut
  (ADR-0106, PT2-I2). `GET /system/license` returns `assets.ceiling`.

### Installation

- **`bastionos` by name after `curl | bash`.** The installer only linked
  the command from `/usr/local/bin`, when it could write there, and said
  nothing otherwise: `bastionos upgrade` was "command not found" for a
  docker-group user, under rootless Docker, or in a root shell without
  `/usr/local/bin` in its PATH. As root, the installer, `bastionos install`
  and `bastionos apply` (so every upgrade) now link it from both
  `/usr/local/bin` and `/usr/bin`; otherwise from `~/.local/bin`; and they
  give the full path (`<dir>/bastionos`) when it is not in PATH. Running
  the curl command again on an installed host makes the links before
  upgrading. **On a host installed with 1.0.0:** run the curl command again,
  or `ln -sf /var/dck/bastionos/bastionos /usr/bin/bastionos` as root.

## [1.0.0] - 2026-11-25

The first numbered version. Installations that followed `main` move to it
with `bastionos upgrade 1.0.0`, Enterprise ones included (their archive is
fetched through the Control Center once the license is checked).

### Community (free: unlimited assets, one organization, one node)

- **Protocols.** SSH, SFTP and SCP with per-file audit and upload and
  download rights; Telnet; RDP and VNC in the browser; the web terminal with
  side-by-side panes; zones and jump hosts; site connectors.
- **Databases.** Native proxies for PostgreSQL, MySQL, MariaDB, MongoDB and
  Redis/Valkey with connection tokens; the SQL workbench in the console;
  every statement, prepared statements with their parameters, recorded before
  it reaches the server; client certificates issued by OpenBao.
- **Kubernetes.** kubectl, k9s and Lens through the database gateway, every
  request decided and recorded.
- **Audit.** Session recording (encrypted per organization), command records,
  replay with watermark, the per-organization hash chain, audit retention.
- **Control.** Access policies with schedules, networks and actions, the
  four-step rule editor; command policies (block, alert, review before
  running); ad hoc commands on up to 500 accounts; session sharing; panic mode
  (targeted or full freeze, OpenBao sealed on request).
- **Identity.** Local accounts, MFA for everyone (TOTP, passkeys, recovery
  codes), LDAP and Active Directory with fallback servers tried in turn when
  one cannot be reached, built-in roles.
- **Secrets.** OpenBao shipped or the customer's own; account secrets
  write-only; password and SSH key rotation from the console; account push.
- **Operations.** One-line installer with HTTPS (Let's Encrypt, own
  certificate, reverse proxy or self-signed), `bastionos upgrade`, encrypted
  backup and restore, air-gapped bundle, Helm chart, metrics and traces.
- **Console.** Two layouts (Console and Classic, light or dark), "My
  accesses" with every account a user may open.

### Enterprise Basic (up to 50 assets)

- Single sign-on per organization: OIDC and SAML 2.0.
- Custom roles.
- SQL Server (native proxy, SQL accounts and Windows accounts signed in by
  the gateway with NTLMv2) and Oracle (SQL workbench) targets.
- Remote gateways and the access relay for external users.
- Audit export to Loki, Elasticsearch, OpenSearch, Syslog and NATS JetStream.

### Enterprise Standard (up to 500 assets)

- Several organizations; live supervision of sessions.
- Access Workflow, Secrets Autopilot, Infrastructure Discovery.
- Recordings and audit kept beyond 90 days.
- Active/passive high availability.

### Enterprise Ultimate (unlimited assets)

- Active/active high availability.
- Compliance Center, Security Intelligence, Operations & HA.

### Licensing

- Four editions in one signed license; the asset cap counts every asset of
  the installation, with 7 days of grace before new assets are refused
  (nothing existing is cut).
- After a license ends: single sign-on stops but local administrators still
  sign in, high availability runs on the primary node only, other Enterprise
  functions turn read-only; sessions, audit, recordings and data are never
  touched. Administrators see a banner 30 days before.
- The system organization counts toward the organization limit, and licenses
  of the former editions are capped (findings of the November penetration
  test).
- Community to Enterprise in place, and back, without reinstalling:
  `bastionos upgrade --edition enterprise|community`.

### Not in 1.0.0

SCIM, RADIUS, SMS alerts and the console in the customer's colours
(Enterprise) are under way and planned for a 1.x version.
