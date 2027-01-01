# ADR-0161: Signing in to the SSH gateway with a key, and the terminal menu

- Status: Accepted
- Date: 2026-12-22
- Builds on: [ADR-0005](0005-gateway-authorization.md) (the control plane
  decides), [ADR-0019](0019-local-authentication-and-sessions.md) and
  [ADR-0022](0022-totp-mfa.md) (sign-in), [ADR-0137](0137-sign-in-rules.md)
  (sign-in rules)

## Context

A user who works in a terminal had to type their BastionOS password at each
`ssh`, and to know the full name of a target (`alice#root@web-01`), which
only the console shows. Users expect what other bastions give: their own
SSH key, and a list of their machines when they connect without naming one.

## Decision

1. **Only the public key reaches BastionOS.** A user registers up to 20
   keys in Settings › **SSH keys** (`user_ssh_keys`, migration 0109). They
   paste a public key, or have one made: the browser makes an Ed25519 key
   (WebCrypto), writes the private half in OpenSSH's format, hands it over
   as a download and sends the public half alone. The private key is stored
   nowhere, not in the database and not in OpenBao: a server that keeps its
   users' private keys could sign in as any of them. A lost key is replaced,
   not recovered. A private key pasted by mistake is refused, never logged
   or stored, and the user is told to replace it.
2. **Accepted keys:** Ed25519, ECDSA P-256, P-384 and P-521, RSA from 2048
   to 8192 bits with SHA-2 signatures. No DSA, no `ssh-rsa` (SHA-1)
   signature, no certificate, no `authorized_keys` option. Keys held by a
   security key (`sk-ssh-ed25519`, `sk-ecdsa-sha2-nistp256`) are accepted
   when pasted.
3. **The key stands for the password, nothing more.** The gateway asks
   the control plane whether the key is the user's
   (`/ssh-key/check`), verifies the signature itself, then asks for a
   session (`/ssh-key/login`). The control plane applies what it applies
   after a password: user active, sign-in rules, second factor, and for a
   directory user that they are still in the directory. A user with an
   authenticator app gives its code after the key; one who must have an app
   and has none is refused. The session is audited with the method
   `ssh_key`.
   - The gateway is trusted for the signature, as it already is for the
     password it relays and for the grants it uses. The check and the
     sign-in are open to the SSH gateways' identity alone, over internal
     mTLS.
   - The check answers the same for an unknown user, a disabled one and an
     unknown key. It says no more than the SSH protocol itself does.
   - The wait after failed passwords (ADR-0019) does not hold a sign-in by
     key: a key is not guessed, and someone who guesses passwords must not
     lock its owner out.
   - A user who signs in to the console through an identity provider may
     register keys too. Their second factor on the gateway is BastionOS's
     own. The provider cannot be asked about them without a browser, so
     their keys open only while the provider is active and has signed them
     in within the last 7 days; past that, the gateway tells them to sign in
     to the console first. Someone removed at the provider loses the
     terminal within that time, at once when BastionOS is told (SCIM) or
     disables them. Amended 2026-12-30: an OpenID Connect provider that gives
     refresh tokens is asked at each sign-in by key (ADR-0031); the 7 days
     still apply.
4. **Keys end with the password.** A new password, or its reset by an
   administrator, removes the user's keys as it ends their sessions and API
   tokens; so does disabling the user. A user disabled by a directory
   synchronization keeps their keys, refused while they are disabled.
   Adding and removing a key are audited (`admin.change`, resource
   `ssh_key`, with the fingerprint). Both are closed to API tokens.
5. **A login name without a target opens a menu.** `ssh -p 2222
   alice@bastion` signs in (key or password), then lists the machines the
   user may open now over SSH, or over Telnet where they offer no SSH:
   machine, address, account, platform, remarks (the asset's description),
   and organization when there are several. The
   list comes from the access policies (`/targets`) and grants nothing:
   each choice asks for a connection, decided, recorded and audited exactly
   as `alice#root@web-01` is. Letters filter, the arrows choose, Enter
   opens; the session's end comes back to the menu, Ctrl-C leaves. Right
   shows all that is known of a machine; Tab shows the machines in their
   folders (the asset tree), the organizations first when there are several.
   - A user reads the descriptions of the machines they may open, and the
     names of the folders above them, nothing of the others. Descriptions
     are cut to 300 characters.
   - Names are shown without control or bidirectional characters, so that an
     asset's name cannot drive the terminal.
   - The recording holds the session with the machine, not the menu.
   - The menu closes after 10 minutes without a key, and keeps the control
     plane session in use only while keys are pressed.
   - One menu per SSH connection; commands, files and port forwarding need
     a named target.
   - It is drawn with plain ANSI sequences by the gateway itself. No
     terminal library was added.

## Rejected

- **Making the key on the server**, or keeping it in OpenBao for a later
  download: see 1.
- **The key alone, without the code**: it would make a file copied from a
  laptop enough to reach every machine.
- **Writing the user's key on the targets**: targets see only the accounts
  the bastion holds.

## Consequences

- Direct logins (`alice#root@web-01`) work as before, with a key or a
  password.
- An SSH client that offers a key BastionOS does not know falls back to the
  password. A client with many keys may exhaust its attempts first:
  `ssh -i <key> -o IdentitiesOnly=yes`.
- During a rolling upgrade, a new gateway in front of an old control plane
  refuses keys and says that the menu is unavailable; passwords and direct
  logins still work.
