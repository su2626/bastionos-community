# The BastionOS client

The BastionOS client is a small application for Windows, macOS and Linux
(ADR-0130). It does two things:

- it shows the console of your bastion in a window of its own, with your
  usual sign-in, second factor or single sign-on;
- it opens the accounts you may use in **your own programs**: PuTTY,
  OpenSSH or your terminal, WinSCP or FileZilla, mstsc or FreeRDP,
  DBeaver or psql. They connect through the bastion, as in the browser:
  the connection is decided by the access rules, audited and recorded, and
  you never see the account's password.

The client and its installers speak English, French, German, Italian,
Spanish and Portuguese, following the language of the system (English
otherwise).

## Install it

No release up to 1.6.6 publishes an installer yet. Once one does, download
the installer of your system from that release (`bastionos-community` on
GitHub, *Releases*), and check it against the `SHA256SUMS` file published
next to it:

- Windows: `BastionOS_<version>_x64-setup.exe` (installs for you only) or
  the `.msi` (for deployment tools).
- macOS: `BastionOS_<version>_universal.dmg`.
- Linux: `.deb`, `.rpm` or `.AppImage`. It needs WebKitGTK 4.1.

The Windows and macOS installers are published once they are signed: a
release that does not list an installer has none yet.

The installer registers the `bastionos://` links: a button of the console
opened in your browser reaches the client.

## Set it up

At its first start the client shows its settings:

1. **Bastions**: give the address of your console, for example
   `https://bastion.example.com`, and **Check and add**. Only the bastions
   listed here can open your programs. Add several if you use several;
   the *Bastions* menu switches between them.
2. **Programs**: choose, for each kind of access, the program to open:
   - Terminal (SSH): OpenSSH, Windows Terminal or PuTTY on Windows;
     Terminal or iTerm2 on macOS; your terminal on Linux.
   - Files (SFTP): WinSCP, FileZilla or Cyberduck.
   - Desktop (RDP, VNC): Remote Desktop Connection (mstsc), Windows App,
     FreeRDP or Remmina.
   - Databases: DBeaver (PostgreSQL, MySQL/MariaDB, SQL Server) or the
     command line client in a terminal (psql, mysql, sqlcmd, redis-cli).
   - *Other program*: any executable, with its arguments one per line and
     the placeholders `{host}`, `{port}`, `{user}`, `{password}`,
     `{asset}`, `{account}` and `{file}` (the `.rdp` file of a desktop).
   Leave the program's path empty when it is installed in its usual place
   or on the `PATH`.
3. **Save**, then **Open** a bastion.

## Open an account in your program

In **Mes accès** (*My access*), next to the browser's buttons, each row
offers **Mon terminal** (*My terminal*), **Mon client de fichiers**,
**Mon client RDP** and **Mon client SQL**, after what the account allows.
In the client they are always there; in a browser, tick *Also open in my
software (BastionOS client)* once.

One click opens the program, already connected:

- a terminal or a file client signs in with a single-use ticket of five
  minutes as its login name: no password, no code;
- a desktop client gets a `.rdp` file holding such a ticket;
- a database client gets a token of one hour as its password, which you
  can revoke in **Bases de données** (*Databases*).

A button of the console opened in a browser asks you first: *A link asks
to open root@web-01, as bob on the bastion Lab, with PuTTY*. Open only
what you just asked for.

## When nothing opens

- *The bastion … is not in the client's settings*: add it in the
  settings, then click the button again.
- *The link expired or was already used*: a link works once, for a
  minute, while your console session is open. Click the button again.
- *The bastion refuses this access*: the access rules refuse it now (time
  window, source address, approval…), as they would in the browser.
- *The chosen program does not open …*: DBeaver Community does not open
  MongoDB or Redis; choose the command line client or another program.
- The program starts and asks to trust the bastion's key or certificate:
  it is the bastion's own (SSH host key, RDP certificate). Compare it with
  what your administrator published.

## Build it

```sh
cd clients/desktop
npm ci
npx tauri build            # installers in src-tauri/target/release/bundle
cd src-tauri && cargo test # unit tests
```

Linux needs `libwebkit2gtk-4.1-dev libgtk-3-dev librsvg2-dev libxdo-dev
libssl-dev`.

## Signing (maintainers)

The workflow `desktop client` builds the installers in the public
repository `bastionos-community` only (GitHub-hosted runners) and attaches
them to the release of each version tag. Windows installers are signed by
[SignPath](https://signpath.org) (free program for open source) when these
are set in `bastionos-community`:

| Name | Kind | Value |
| --- | --- | --- |
| `SIGNPATH_API_TOKEN` | secret | API token of a SignPath CI user that may submit to the project |
| `SIGNPATH_ORGANIZATION_ID` | variable | the organization's ID in SignPath |
| `SIGNPATH_PROJECT_SLUG` | variable | the project, for example `bastionos-client` |
| `SIGNPATH_SIGNING_POLICY_SLUG` | variable | for example `release-signing` |

In SignPath, the project's trusted build system is GitHub.com for
`su2626/bastionos-community`, and its artifact configuration signs the
files of a zip with Authenticode:

```xml
<artifact-configuration xmlns="http://signpath.io/artifact-configuration/v1">
  <zip-file>
    <pe-file path="*.exe"><authenticode-sign/></pe-file>
    <msi-file path="*.msi"><authenticode-sign/></msi-file>
  </zip-file>
</artifact-configuration>
```

Without them the Windows installers are built but not attached to the
release, since Windows would show *unknown publisher*. macOS builds are
signed ad hoc, and stay out of the release too until an Apple Developer ID
and notarization are configured.
