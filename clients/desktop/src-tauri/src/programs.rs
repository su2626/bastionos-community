// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

//! The programs of the computer the client opens (ADR-0130), and how: an
//! executable and its arguments, one value per argument, never through a
//! shell. A terminal opened on macOS or Linux runs a script of the client's
//! own, written in a folder only the user reads and removed as it starts.

use crate::config::Choice;
use crate::launch::Launch;
use serde::Serialize;
use std::path::{Path, PathBuf};

/// A preset program offered in the settings.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Preset {
    pub id: &'static str,
    pub name: &'static str,
}

const fn p(id: &'static str, name: &'static str) -> Preset {
    Preset { id, name }
}

/// The presets of a kind ("ssh", "sftp", "rdp" for rdp and vnc,
/// "database"), the default first, then "custom".
pub fn presets(kind: &str) -> Vec<Preset> {
    let mut out = match kind {
        "ssh" if cfg!(windows) => vec![
            p("openssh", "OpenSSH (Windows)"),
            p("windows-terminal", "Windows Terminal"),
            p("putty", "PuTTY"),
        ],
        "ssh" if cfg!(target_os = "macos") => vec![p("terminal", "Terminal"), p("iterm", "iTerm2")],
        "ssh" => vec![
            p("x-terminal-emulator", "Terminal (x-terminal-emulator)"),
            p("gnome-terminal", "GNOME Terminal"),
            p("konsole", "Konsole"),
        ],
        "sftp" if cfg!(windows) => vec![p("winscp", "WinSCP"), p("filezilla", "FileZilla")],
        "sftp" if cfg!(target_os = "macos") => vec![p("filezilla", "FileZilla"), p("cyberduck", "Cyberduck")],
        "sftp" => vec![p("filezilla", "FileZilla")],
        "rdp" if cfg!(windows) => vec![p("mstsc", "Remote Desktop Connection (mstsc)")],
        "rdp" if cfg!(target_os = "macos") => vec![p("rdp-file", "Windows App / Microsoft Remote Desktop")],
        "rdp" => vec![
            p("xfreerdp", "FreeRDP (xfreerdp)"),
            p("xfreerdp3", "FreeRDP 3 (xfreerdp3)"),
            p("remmina", "Remmina"),
        ],
        "database" => vec![
            p("dbeaver", "DBeaver"),
            p("cli", "Command line client (psql, mysql, sqlcmd, redis-cli)"),
        ],
        _ => vec![],
    };
    out.push(p("custom", "Other program"));
    out
}

/// The setting of a launch kind: rdp and vnc share one.
pub fn setting_of(kind: &str) -> &str {
    if kind == "vnc" {
        "rdp"
    } else {
        kind
    }
}

/// What to run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    pub program: PathBuf,
    pub args: Vec<String>,
    /// Environment of the program: a database client's password.
    pub env: Vec<(String, String)>,
    /// Files written for the launch, removed a few minutes later.
    pub files: Vec<PathBuf>,
    /// A console program run in a console of its own (Windows).
    pub new_console: bool,
}

/// Why nothing can be run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanError {
    /// The preset does not open this protocol: the setting must change.
    Unsupported(String),
    /// A custom program without a path.
    NoProgram,
    Io(String),
}

/// The .rdp file of a native ticket (ADR-0109), as the console writes it.
pub fn rdp_file(host: &str, port: u16, ticket: &str) -> String {
    let h = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let address = if port == 3389 { h } else { format!("{h}:{port}") };
    [
        format!("full address:s:{address}"),
        format!("username:s:{ticket}"),
        "prompt for credentials:i:0".into(),
        "enablecredsspsupport:i:0".into(),
        "authentication level:i:2".into(),
        "negotiate security layer:i:1".into(),
        // The clipboard and the exchange drive (ADR-0135), allowed by the
        // gateway as the access's upload and download are.
        "redirectclipboard:i:1".into(),
        "redirectdrives:i:1".into(),
        "drivestoredirect:s:*".into(),
        "redirectprinters:i:0".into(),
        "redirectsmartcards:i:0".into(),
        "redirectcomports:i:0".into(),
        "audiomode:i:2".into(),
        // Full screen, then scaled to the window: the gateway keeps the
        // size of the start.
        "screen mode id:i:2".into(),
        "dynamic resolution:i:0".into(),
        "smart sizing:i:1".into(),
        String::new(),
    ]
    .join("\r\n")
}

/// A value in single quotes for sh.
pub fn sh_quote(v: &str) -> String {
    format!("'{}'", v.replace('\'', r"'\''"))
}

/// host for user@host: an IPv6 address in brackets.
fn at_host(host: &str) -> String {
    if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

/// The program at choice.path, else the preset's name, else the first of
/// the usual places that exists.
fn exe(choice: &Choice, name: &str, places: &[&str]) -> PathBuf {
    if let Some(p) = choice.path.as_deref().filter(|p| !p.trim().is_empty()) {
        return PathBuf::from(p.trim());
    }
    places
        .iter()
        .map(PathBuf::from)
        .find(|p| p.is_file())
        .unwrap_or_else(|| PathBuf::from(name))
}

/// A database client on the command line: the program, its arguments and
/// the environment that carries the password.
/// A program, its arguments and its environment.
type Command = (String, Vec<String>, Vec<(String, String)>);

fn cli(l: &Launch) -> Result<Command, PlanError> {
    let (host, port, user) = (l.host().to_string(), l.port.to_string(), l.username.clone());
    let pw = l.password.clone().unwrap_or_default();
    Ok(match l.protocol.as_str() {
        "postgresql" => (
            "psql".into(),
            vec![
                "-h".into(),
                host,
                "-p".into(),
                port,
                "-U".into(),
                user,
                "-d".into(),
                "postgres".into(),
            ],
            vec![("PGPASSWORD".into(), pw)],
        ),
        "mysql" => (
            "mysql".into(),
            vec!["-h".into(), host, "-P".into(), port, "-u".into(), user],
            vec![("MYSQL_PWD".into(), pw)],
        ),
        "sqlserver" => (
            "sqlcmd".into(),
            vec!["-S".into(), format!("{host},{port}"), "-U".into(), user],
            vec![("SQLCMDPASSWORD".into(), pw)],
        ),
        "redis" => (
            "redis-cli".into(),
            vec!["-h".into(), host, "-p".into(), port, "--user".into(), user],
            vec![("REDISCLI_AUTH".into(), pw)],
        ),
        other => return Err(PlanError::Unsupported(other.into())),
    })
}

/// DBeaver's -con value, for the protocols DBeaver Community opens.
fn dbeaver_connection(l: &Launch) -> Result<String, PlanError> {
    let (driver, database) = match l.protocol.as_str() {
        "postgresql" => ("postgresql", "postgres"),
        "mysql" => ("mysql", ""),
        "sqlserver" => ("mssql_jdbc_ms_new", "master"),
        other => return Err(PlanError::Unsupported(other.into())),
    };
    let mut v = vec![
        format!("driver={driver}"),
        format!("host={}", l.host()),
        format!("port={}", l.port),
        format!("user={}", l.username),
        format!("password={}", l.password.as_deref().unwrap_or_default()),
        format!("name=BastionOS {}@{}", l.account_username, l.asset_name),
        "savePassword=false".into(),
        "connect=true".into(),
        "openConsole=true".into(),
    ];
    if !database.is_empty() {
        v.push(format!("database={database}"));
    }
    Ok(v.join("|"))
}

/// Replaces the placeholders of a custom program's argument.
fn fill(arg: &str, l: &Launch, file: Option<&Path>) -> String {
    arg.replace("{host}", l.host())
        .replace("{port}", &l.port.to_string())
        .replace("{user}", &l.username)
        .replace("{password}", l.password.as_deref().unwrap_or_default())
        .replace("{asset}", &l.asset_name)
        .replace("{account}", &l.account_username)
        .replace("{file}", &file.map(|f| f.to_string_lossy().into_owned()).unwrap_or_default())
}

/// The terminal of the ssh setting runs program with args and env: on
/// Windows in a console of its own, elsewhere through a script of the
/// client's own in dir.
fn in_terminal(terminal: &Choice, program: &str, args: Vec<String>, env: Vec<(String, String)>, dir: &Path) -> Result<Plan, PlanError> {
    if cfg!(windows) {
        return Ok(Plan {
            program: PathBuf::from(program),
            args,
            env,
            files: vec![],
            new_console: true,
        });
    }
    // The script removes itself before anything else: the password it may
    // hold stays on disk the time the terminal takes to start.
    let mut script = String::from("#!/bin/sh\nrm -f -- \"$0\"\n");
    for (k, v) in &env {
        script.push_str(&format!("{k}={}; export {k}\n", sh_quote(v)));
    }
    let line: Vec<String> = std::iter::once(program.to_string()).chain(args).map(|a| sh_quote(&a)).collect();
    script.push_str(&format!(
        "{}\nstatus=$?\nprintf '\\n[%s]\\n' \"$status\"\nprintf 'Press Enter to close. '\nread _\n",
        line.join(" ")
    ));
    let file = write_private(dir, if cfg!(target_os = "macos") { "command" } else { "sh" }, &script, true)?;
    let path = file.to_string_lossy().into_owned();
    let preset = terminal.preset.as_str();
    let plan = if cfg!(target_os = "macos") {
        let app = if preset == "iterm" { "iTerm" } else { "Terminal" };
        Plan {
            program: "open".into(),
            args: vec!["-a".into(), app.into(), path],
            ..Default::default()
        }
    } else {
        match preset {
            "gnome-terminal" => Plan {
                program: exe(terminal, "gnome-terminal", &[]),
                args: vec!["--".into(), "/bin/sh".into(), path],
                ..Default::default()
            },
            "konsole" => Plan {
                program: exe(terminal, "konsole", &[]),
                args: vec!["-e".into(), "/bin/sh".into(), path],
                ..Default::default()
            },
            _ => Plan {
                program: exe(terminal, "x-terminal-emulator", &[]),
                args: vec!["-e".into(), "/bin/sh".into(), path],
                ..Default::default()
            },
        }
    };
    Ok(Plan { files: vec![file], ..plan })
}

/// Writes content to a new file of dir that only the user reads.
pub fn write_private(dir: &Path, ext: &str, content: &str, executable: bool) -> Result<PathBuf, PlanError> {
    std::fs::create_dir_all(dir).map_err(|e| PlanError::Io(e.to_string()))?;
    let mut name = [0u8; 12];
    getrandom(&mut name);
    let file = dir.join(format!(
        "launch-{}.{ext}",
        name.iter().map(|b| format!("{b:02x}")).collect::<String>()
    ));
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(if executable { 0o700 } else { 0o600 });
    }
    #[cfg(not(unix))]
    let _ = executable;
    let mut f = o.open(&file).map_err(|e| PlanError::Io(e.to_string()))?;
    std::io::Write::write_all(&mut f, content.as_bytes()).map_err(|e| PlanError::Io(e.to_string()))?;
    Ok(file)
}

/// Random bytes for file names, from the clock and the process when the
/// system gives none: names need to be unique, not secret.
fn getrandom(buf: &mut [u8]) {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    for chunk in buf.chunks_mut(8) {
        let mut h = RandomState::new().build_hasher();
        h.write_u128(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos()),
        );
        h.write_u32(std::process::id());
        let v = h.finish().to_le_bytes();
        chunk.copy_from_slice(&v[..chunk.len()]);
    }
}

/// The plan of launch l with the programs set: choice for its kind, and
/// terminal (the ssh setting) for what runs in a terminal. dir is the
/// client's private folder for the files of launches.
pub fn plan(l: &Launch, choice: &Choice, terminal: &Choice, dir: &Path) -> Result<Plan, PlanError> {
    let kind = setting_of(&l.kind);
    let preset = if choice.preset.is_empty() {
        presets(kind).first().map_or("custom", |p| p.id).to_string()
    } else {
        choice.preset.clone()
    };
    let target = format!("{}@{}", l.username, at_host(l.host()));
    let port = l.port.to_string();
    if preset == "custom" {
        let program = choice
            .path
            .as_deref()
            .filter(|p| !p.trim().is_empty())
            .ok_or(PlanError::NoProgram)?;
        let file = if kind == "rdp" {
            Some(write_private(dir, "rdp", &rdp_file(l.host(), l.port, &l.username), false)?)
        } else {
            None
        };
        let args = choice.args.iter().map(|a| fill(a, l, file.as_deref())).collect();
        return Ok(Plan {
            program: PathBuf::from(program.trim()),
            args,
            files: file.into_iter().collect(),
            ..Default::default()
        });
    }
    match (kind, preset.as_str()) {
        ("ssh", "putty") => Ok(Plan {
            program: exe(
                choice,
                "putty.exe",
                &[r"C:\Program Files\PuTTY\putty.exe", r"C:\Program Files (x86)\PuTTY\putty.exe"],
            ),
            args: vec!["-ssh".into(), "-P".into(), port, target],
            ..Default::default()
        }),
        ("ssh", "windows-terminal") => Ok(Plan {
            program: exe(choice, "wt.exe", &[]),
            args: vec!["ssh".into(), "-p".into(), port, target],
            ..Default::default()
        }),
        ("ssh", "openssh") => Ok(Plan {
            program: exe(choice, "ssh.exe", &[r"C:\Windows\System32\OpenSSH\ssh.exe"]),
            args: vec!["-p".into(), port, target],
            new_console: true,
            ..Default::default()
        }),
        ("ssh", _) => in_terminal(choice, "ssh", vec!["-p".into(), port, target], vec![], dir),
        ("sftp", "winscp") => Ok(Plan {
            program: exe(
                choice,
                "WinSCP.exe",
                &[r"C:\Program Files (x86)\WinSCP\WinSCP.exe", r"C:\Program Files\WinSCP\WinSCP.exe"],
            ),
            args: vec![format!("sftp://{target}:{port}/")],
            ..Default::default()
        }),
        ("sftp", "cyberduck") => Ok(Plan {
            program: "open".into(),
            args: vec!["-a".into(), "Cyberduck".into(), format!("sftp://{target}:{port}/")],
            ..Default::default()
        }),
        ("sftp", _) if cfg!(target_os = "macos") => Ok(Plan {
            program: "open".into(),
            args: vec!["-a".into(), "FileZilla".into(), "--args".into(), format!("sftp://{target}:{port}")],
            ..Default::default()
        }),
        ("sftp", _) => Ok(Plan {
            program: exe(choice, "filezilla", &[r"C:\Program Files\FileZilla FTP Client\filezilla.exe"]),
            args: vec![format!("sftp://{target}:{port}")],
            ..Default::default()
        }),
        ("rdp", "xfreerdp") | ("rdp", "xfreerdp3") => Ok(Plan {
            program: exe(choice, &preset, &[]),
            args: vec![
                format!("/v:{}:{}", at_host(l.host()), l.port),
                format!("/u:{}", l.username),
                "/p:x".into(),
                "/sec:tls".into(),
                "/cert:tofu".into(),
                "/dynamic-resolution".into(),
                "+clipboard".into(),
            ],
            ..Default::default()
        }),
        ("rdp", _) => {
            let file = write_private(dir, "rdp", &rdp_file(l.host(), l.port, &l.username), false)?;
            let f = file.to_string_lossy().into_owned();
            let (program, args) = match preset.as_str() {
                "remmina" => (exe(choice, "remmina", &[]), vec!["-c".into(), f]),
                "mstsc" => (exe(choice, "mstsc.exe", &[r"C:\Windows\System32\mstsc.exe"]), vec![f]),
                _ => (PathBuf::from("open"), vec![f]),
            };
            Ok(Plan {
                program,
                args,
                files: vec![file],
                ..Default::default()
            })
        }
        ("database", "cli") => {
            let (program, args, env) = cli(l)?;
            in_terminal(terminal, &program, args, env, dir)
        }
        ("database", _) => Ok(Plan {
            program: exe(
                choice,
                "dbeaver",
                &[
                    r"C:\Program Files\DBeaver\dbeaver.exe",
                    "/Applications/DBeaver.app/Contents/MacOS/dbeaver",
                    "/usr/bin/dbeaver",
                    "/usr/share/dbeaver-ce/dbeaver",
                ],
            ),
            args: vec!["-con".into(), dbeaver_connection(l)?],
            ..Default::default()
        }),
        _ => Err(PlanError::Unsupported(preset)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn launch(kind: &str, protocol: &str) -> Launch {
        let db = kind == "database";
        Launch {
            kind: kind.into(),
            protocol: protocol.into(),
            host: Some("bastion.example".into()),
            port: if db { 15432 } else { 22 },
            username: if db { "bob#app_ro@pg-prod".into() } else { "T".repeat(64) },
            password: db.then(|| "bdt_secret".into()),
            user: "bob".into(),
            asset_name: "pg-prod".into(),
            account_username: "app_ro".into(),
        }
    }

    fn choice(preset: &str) -> Choice {
        Choice {
            preset: preset.into(),
            ..Default::default()
        }
    }

    #[test]
    fn shells_and_files() {
        let dir = tempfile::tempdir().unwrap();
        let l = launch("ssh", "ssh");
        let t = format!("{}@bastion.example", "T".repeat(64));
        let p = plan(&l, &choice("putty"), &choice(""), dir.path()).unwrap();
        assert_eq!(p.args, vec!["-ssh".to_string(), "-P".into(), "22".into(), t.clone()]);
        let p = plan(
            &l,
            &Choice {
                preset: "putty".into(),
                path: Some(r"D:\tools\putty.exe".into()),
                args: vec![],
            },
            &choice(""),
            dir.path(),
        )
        .unwrap();
        assert_eq!(p.program, PathBuf::from(r"D:\tools\putty.exe"));
        let p = plan(&launch("sftp", "ssh"), &choice("winscp"), &choice(""), dir.path()).unwrap();
        assert_eq!(p.args, vec![format!("sftp://{t}:22/")]);
    }

    #[cfg(unix)]
    #[test]
    fn terminal_script() {
        let dir = tempfile::tempdir().unwrap();
        let p = plan(&launch("database", "postgresql"), &choice("cli"), &choice("konsole"), dir.path()).unwrap();
        let script = std::fs::read_to_string(&p.files[0]).unwrap();
        assert!(script.starts_with("#!/bin/sh\nrm -f -- \"$0\"\n"));
        assert!(script.contains("PGPASSWORD='bdt_secret'; export PGPASSWORD"));
        assert!(script.contains("'psql' '-h' 'bastion.example' '-p' '15432' '-U' 'bob#app_ro@pg-prod' '-d' 'postgres'"));
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&p.files[0]).unwrap().permissions().mode() & 0o777, 0o700);
        assert!(!p.args.iter().any(|a| a.contains("bdt_")), "the password is not an argument");
    }

    #[test]
    fn desktops() {
        let dir = tempfile::tempdir().unwrap();
        let mut l = launch("rdp", "rdp");
        l.port = 13389;
        let p = plan(&l, &choice("mstsc"), &choice(""), dir.path()).unwrap();
        let f = std::fs::read_to_string(&p.files[0]).unwrap();
        assert!(f.contains("full address:s:bastion.example:13389\r\n") && f.contains(&format!("username:s:{}\r\n", "T".repeat(64))));
        assert!(f.contains("redirectdrives:i:1") && f.contains("redirectprinters:i:0"));
        let p = plan(&launch("vnc", "vnc"), &choice("xfreerdp"), &choice(""), dir.path()).unwrap();
        assert!(p.args.contains(&format!("/u:{}", "T".repeat(64))) && p.files.is_empty());
    }

    #[test]
    fn databases() {
        let dir = tempfile::tempdir().unwrap();
        let p = plan(&launch("database", "postgresql"), &choice("dbeaver"), &choice(""), dir.path()).unwrap();
        assert_eq!(p.args[0], "-con");
        assert!(p.args[1].starts_with("driver=postgresql|host=bastion.example|port=15432|user=bob#app_ro@pg-prod|password=bdt_secret|"));
        assert_eq!(
            plan(&launch("database", "mongodb"), &choice("dbeaver"), &choice(""), dir.path()),
            Err(PlanError::Unsupported("mongodb".into()))
        );
    }

    #[test]
    fn custom_programs() {
        let dir = tempfile::tempdir().unwrap();
        let c = Choice {
            preset: "custom".into(),
            path: Some("/opt/tool".into()),
            args: vec!["--to={user}@{host}:{port}".into(), "{asset} {account}".into()],
        };
        let p = plan(&launch("ssh", "ssh"), &c, &choice(""), dir.path()).unwrap();
        assert_eq!(p.program, PathBuf::from("/opt/tool"));
        assert_eq!(
            p.args,
            vec![format!("--to={}@bastion.example:22", "T".repeat(64)), "pg-prod app_ro".into()]
        );
        assert_eq!(
            plan(&launch("ssh", "ssh"), &choice("custom"), &choice(""), dir.path()),
            Err(PlanError::NoProgram)
        );
    }

    #[test]
    fn quoting() {
        assert_eq!(sh_quote("a'b"), r"'a'\''b'");
    }
}
