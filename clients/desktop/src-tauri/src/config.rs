// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

//! The client's settings: the bastions it opens and trusts for launches,
//! and the program chosen for each kind of launch. Kept in config.json of
//! the application's configuration folder, never a secret.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use url::Url;

/// A bastion the client was set up for.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Bastion {
    /// A name of the user's choice.
    pub name: String,
    /// The console's address: https, a host, an optional port, nothing
    /// else (see [`normalize_bastion`]).
    pub url: String,
}

impl Bastion {
    /// host[:port] of the console, as the console writes it in its links.
    pub fn authority(&self) -> Option<String> {
        authority(&Url::parse(&self.url).ok()?)
    }
}

/// host[:port] of an https URL: the port only when it is not 443.
pub fn authority(u: &Url) -> Option<String> {
    let host = u.host_str()?.to_ascii_lowercase();
    Some(match u.port() {
        Some(p) if p != 443 => format!("{host}:{p}"),
        _ => host,
    })
}

/// The program chosen for a kind of launch: a preset of
/// [`crate::programs`], with the path of its executable when it is not
/// found by itself, or "custom" with a path and arguments.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Choice {
    #[serde(default)]
    pub preset: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Arguments of a custom program, each one argument; placeholders
    /// {host} {port} {user} {password} {asset} {account} {file}.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
}

/// The programs of each kind of launch.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Programs {
    #[serde(default)]
    pub ssh: Choice,
    #[serde(default)]
    pub sftp: Choice,
    #[serde(default)]
    pub rdp: Choice,
    #[serde(default)]
    pub database: Choice,
}

/// The settings.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Settings {
    #[serde(default)]
    pub bastions: Vec<Bastion>,
    /// The URL of the bastion the window opens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current: Option<String>,
    #[serde(default)]
    pub programs: Programs,
}

impl Settings {
    /// The bastion whose console's host[:port] is authority.
    pub fn bastion_for(&self, authority: &str) -> Option<&Bastion> {
        let want = authority.to_ascii_lowercase();
        self.bastions.iter().find(|b| b.authority().as_deref() == Some(want.as_str()))
    }

    /// The bastion the window opens: the current one, else the first.
    pub fn current_bastion(&self) -> Option<&Bastion> {
        self.current
            .as_ref()
            .and_then(|c| self.bastions.iter().find(|b| &b.url == c))
            .or_else(|| self.bastions.first())
    }

    /// Checks and normalizes what the settings window sends.
    pub fn validated(mut self) -> Result<Self, String> {
        let mut seen = Vec::new();
        for b in &mut self.bastions {
            b.url = normalize_bastion(&b.url)?;
            b.name = b.name.trim().chars().take(80).collect();
            if b.name.is_empty() {
                b.name = b.authority().unwrap_or_default();
            }
            if seen.contains(&b.url) {
                return Err(format!("{} is listed twice", b.url));
            }
            seen.push(b.url.clone());
        }
        if let Some(c) = &self.current {
            if !seen.contains(c) {
                self.current = self.bastions.first().map(|b| b.url.clone());
            }
        }
        for c in [&self.programs.ssh, &self.programs.sftp, &self.programs.rdp, &self.programs.database] {
            if c.args.len() > 40 || c.args.iter().any(|a| a.len() > 1000) {
                return Err("too many or too long arguments".into());
            }
            if let Some(p) = &c.path {
                if p.len() > 1000 || p.chars().any(char::is_control) {
                    return Err("invalid program path".into());
                }
            }
        }
        Ok(self)
    }
}

/// The console's address as the client keeps it: https://host[:port], no
/// user, path, query or fragment. A bare host is taken as https.
pub fn normalize_bastion(input: &str) -> Result<String, String> {
    let s = input.trim();
    let with_scheme = if s.contains("://") { s.to_string() } else { format!("https://{s}") };
    let u = Url::parse(&with_scheme).map_err(|_| format!("{s}: not an address"))?;
    if u.scheme() != "https" {
        return Err(format!("{s}: the console must be reached in https"));
    }
    if !u.username().is_empty()
        || u.password().is_some()
        || u.query().is_some()
        || u.fragment().is_some()
        || (u.path() != "/" && !u.path().is_empty())
    {
        return Err(format!(
            "{s}: give the console's address only, for example https://bastion.example.com"
        ));
    }
    let a = authority(&u).ok_or_else(|| format!("{s}: no host"))?;
    Ok(format!("https://{a}"))
}

/// Reads the settings at path; missing or unreadable: none.
pub fn load(path: &Path) -> Settings {
    std::fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice::<Settings>(&b).ok())
        .and_then(|s| s.validated().ok())
        .unwrap_or_default()
}

/// Writes the settings at path, through a temporary file.
pub fn save(path: &Path, s: &Settings) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp: PathBuf = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(s)?)?;
    std::fs::rename(tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bastion_addresses() {
        assert_eq!(normalize_bastion("bastion.example").unwrap(), "https://bastion.example");
        assert_eq!(
            normalize_bastion("https://Bastion.Example:443/").unwrap(),
            "https://bastion.example"
        );
        assert_eq!(
            normalize_bastion("https://bastion.example:8443").unwrap(),
            "https://bastion.example:8443"
        );
        assert!(normalize_bastion("http://bastion.example").is_err());
        assert!(normalize_bastion("https://u:p@bastion.example").is_err());
        assert!(normalize_bastion("https://bastion.example/console").is_err());
        assert!(normalize_bastion("https://bastion.example/?x=1").is_err());
        assert!(normalize_bastion("javascript:alert(1)").is_err());
    }

    #[test]
    fn bastion_lookup() {
        let s = Settings {
            bastions: vec![
                Bastion {
                    name: "a".into(),
                    url: "https://a.example".into(),
                },
                Bastion {
                    name: "b".into(),
                    url: "https://b.example:8443".into(),
                },
            ],
            ..Default::default()
        }
        .validated()
        .unwrap();
        assert_eq!(s.bastion_for("A.example").unwrap().name, "a");
        assert_eq!(s.bastion_for("b.example:8443").unwrap().name, "b");
        assert!(s.bastion_for("b.example").is_none());
        assert!(s.bastion_for("evil.example").is_none());
        assert_eq!(s.current_bastion().unwrap().name, "a");
    }

    #[test]
    fn saved_and_read_again() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("config.json");
        let s = Settings {
            bastions: vec![Bastion {
                name: "lab".into(),
                url: "https://lab.example".into(),
            }],
            current: Some("https://lab.example".into()),
            programs: Programs {
                ssh: Choice {
                    preset: "putty".into(),
                    ..Default::default()
                },
                ..Default::default()
            },
        };
        save(&p, &s).unwrap();
        assert_eq!(load(&p), s);
    }
}
