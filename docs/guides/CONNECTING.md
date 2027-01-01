# Connecting through BastionOS

This guide is for the people who use the bastion: engineers, DBAs and
contractors. Administrators should read [GETTING-STARTED](GETTING-STARTED.md).

Every connection is decided by your organization's access rules when you
open it. It is recorded, and an administrator can watch it or end it. You
never see or type the target's password: the bastion signs in for you.

## 1. Signing in to the console

Open the address your administrator gave you, for example
`https://bastion.example.com`. Sign in with your BastionOS user name and
password, or with your company's single sign-on button. After that, give
the code of your authenticator app if your account has one. An
administrator must set one up: the console asks for it at the first
sign-in.

The home page, **Mes accès** (*My access*), lists everything you may open,
whatever the kind: each server, desktop, database or cluster has an icon of
its kind and one button per way to open it. Search by name, address or
tag, narrow to a kind with the chips or to a folder with the tree, and
star the ones you use often. **Settings** holds your second factor,
passkeys, language and themes.

## 2. Servers over SSH

### From the browser

Click **Terminal** on the server's row in **Mes accès** (or **Fichiers**
for file transfers), or open **Terminal** (a new tab), find the server in
the tree or with the search, and double-click it. The tree holds
everything you may open, servers, desktops, databases and clusters
together, each with the icon of its kind, and each session opens as a tab
at the top of the terminal space. **Reconnect** asks for a new connection
when the line drops.

### From your own SSH client

```sh
ssh -p 2222 alice@bastion.example.com
```

A menu lists your servers: type to search, choose with the arrows, press
Enter. The Right arrow shows the details of a server, Tab shows the servers
in their folders. When you leave the server you come back to the list; Ctrl-C closes it.

To go straight to a server:

```sh
ssh -p 2222 'alice#root@web-01'@bastion.example.com
```

The login name is `<you>#<account>@<server>`. If you belong to several
organizations that each have a server of that name, add the organization:
`'alice#root@web-01#acme'`. Then give your BastionOS password and a code
of your app. The port is the one your administrator published (2222 by
default).

**Your SSH key instead of the password.** In **Settings > SSH keys**,
generate a key (your browser downloads the private key, which is kept
nowhere else) or paste the public key you already have
(`~/.ssh/id_ed25519.pub`). The page gives the command to copy. The code of
your app is still asked. With single sign-on, sign in to the console
at least once every 7 days to keep using it. Changing your password
removes your keys: add them again.

```sh
chmod 600 ~/.ssh/bastionos-laptop.key   # Linux, macOS
ssh -i ~/.ssh/bastionos-laptop.key -p 2222 alice@bastion.example.com
```

File transfers use the same name, with SFTP: `sftp -P 2222
'alice#root@web-01'@bastion.example.com`, or `scp` (OpenSSH 9 and later
use SFTP). Each file is recorded.

Telnet equipment (switches, old appliances) opens the same way, from the
browser or from `ssh`. The bastion types the password at the device's
prompts.

### Commands that need approval

Some commands may be blocked or held for a reviewer by your
organization's command rules. When a command waits, the terminal says so,
and it runs once a reviewer accepts it (**Command reviews**). Neither you
nor someone typing in your shared session can approve your own command.

## 3. Databases

Click **Client natif** on the database's row in **Mes accès** (or open
**Databases** and pick the account). The console gives you a
connection token (valid for 1, 8 or 24 hours) and shows it once, together
with the command for your client. Use the token as the password. The user
name is always `<you>#<account>@<server>`, and the connection is always
encrypted.

| Database | Example |
|---|---|
| PostgreSQL | `psql "host=bastion.example.com port=15432 user=alice#app@db-01 dbname=app sslmode=require"` |
| MySQL, MariaDB | `mysql -h bastion.example.com -P 13306 -u 'alice#app@db-02' -p --ssl-mode=REQUIRED` |
| SQL Server | `sqlcmd -S 'tcp:bastion.example.com,11433' -U 'alice#sa@db-03'` |
| MongoDB | `mongosh --tls --host bastion.example.com --port 17017 --authenticationMechanism PLAIN --authenticationDatabase '$external' -u 'alice#app@mongo-01' -p` |
| Redis, Valkey | `redis-cli --tls -h bastion.example.com -p 16379 --user 'alice#default@cache-01' --askpass` |
| Oracle Database | JDBC thin `jdbc:oracle:thin:@tcps://bastion.example.com:12484/bastion_…` (SQL Developer, DBeaver), or `tcps://bastion.example.com:12484/bastion_…` for python-oracledb, go-ora, node-oracledb |
| Kubernetes | the console gives a kubeconfig for `kubectl`, k9s or Lens (port 16443) |

DBeaver, DataGrip, pgAdmin and the usual drivers work with the same host,
port, user name and token. You can list your tokens and revoke them from
the same page.

**Atelier SQL** on the row, or a double click on the database in the
terminal space's tree, opens a SQL workbench in a tab of the terminal
space (PostgreSQL, MySQL, MariaDB, SQL Server, Oracle Database), with the
same rules and records. In the tree, the **application** method of the
connection window gives a token for the client of your computer, as
**Client natif** does; Redis, MongoDB and Kubernetes open that way only.

For Oracle Database, open **Databases** and click **Obtenir un jeton** on
the account: the console asks for the service name of the database on the
server (for example `FREEPDB1`), then gives a service name of its own,
`bastion_…`, with the EZConnect address and the JDBC URL. Connect over TCPS
to that service name, with the token as the password; the user name does
not matter. Thin clients only: JDBC thin (SQL Developer, DBeaver),
python-oracledb, go-ora and node-oracledb in thin mode. SQL\*Plus and other
OCI (thick) clients are refused. If the bastion's certificate is not
trusted, add it to the client's wallet or trust store.

In the workbench, give the service name (for example `FREEPDB1`) when it
asks for it. End a PL/SQL block with a line holding only `/`, as in
SQL\*Plus.

## 4. Remote desktops

Click **Bureau RDP** (or **Bureau VNC**) on the machine's row in **Mes accès**, with the account
chosen on that row, or double-click the machine in the terminal space's
tree. RDP (Windows) and VNC sessions open in a tab of the terminal space,
beside the shells and the workbenches. Copy and paste (text only) depends on what the
access rule allows. Files go through the exchange drive of a native RDP
client, not through the browser.

## 4 bis. Your own programs, in one click

The BastionOS client has no published installer yet, up to 1.6.6. With
the [BastionOS client](DESKTOP-CLIENT.md) installed, *My access*
opens an account in PuTTY, your terminal, WinSCP, mstsc, DBeaver or psql,
already connected through the bastion: no password to type, the same
rules, audit and recording as in the browser.

## 5. Asking for access

When your organization uses approvals (premium Access Workflow), open
**Requests**, choose the accounts, say why and for how long, and send. You
get the access when the approvers accept, for the time they granted. An
approver may shorten or lengthen it, or move its start, and says why: the
request shows what you asked and what you got. You can end it early.

## 6. Sharing a session

From an open SSH session in the browser, **Share** invites a colleague to
watch it or to type in it. They join from **Shared sessions**. You can end
the invitation at any time.

## 7. What is recorded

- Every connection: who, which account, from where, when, and the rule
  that allowed it.
- SSH and Telnet sessions, their commands and the files transferred.
- Database statements, but never their results. Passwords written in a
  statement are recorded as `***`.
- Desktop sessions.
- Kubernetes `exec` and `attach` streams.

What you type into a password prompt on the target is not recorded as a
command.
