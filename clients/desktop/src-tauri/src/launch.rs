// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

//! bastionos:// links (ADR-0130). A link carries the console's host and a
//! launch code, nothing else: the client opens it only for a bastion it was
//! set up for, redeems the code there over https, and checks every field of
//! the answer before any of it reaches a program's arguments.

use serde::Deserialize;
use std::net::IpAddr;
use std::time::Duration;
use url::Url;

/// The scheme of the links.
pub const SCHEME: &str = "bastionos";

/// A link to open: the console's host[:port] and the code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    pub bastion: String,
    pub code: String,
}

/// Why a link or an answer is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// Not a bastionos://launch link with a bastion and a code.
    Malformed,
    /// A bastion the client was not set up for.
    UnknownBastion(String),
    /// The bastion refused the code (used, expired, session ended).
    Expired,
    /// The bastion refused the access now.
    Denied(String),
    /// The bastion could not be reached, or answered nonsense.
    Unreachable(String),
    /// The bastion's answer holds a value the client will not pass on.
    Invalid(&'static str),
}

/// Reads a bastionos://launch link.
pub fn parse_link(s: &str) -> Result<Link, Refusal> {
    if s.len() > 2048 {
        return Err(Refusal::Malformed);
    }
    let u = Url::parse(s).map_err(|_| Refusal::Malformed)?;
    if u.scheme() != SCHEME || u.host_str() != Some("launch") {
        return Err(Refusal::Malformed);
    }
    let (mut bastion, mut code) = (None, None);
    for (k, v) in u.query_pairs() {
        match k.as_ref() {
            "bastion" if bastion.is_none() => bastion = Some(v.to_ascii_lowercase()),
            "code" if code.is_none() => code = Some(v.into_owned()),
            _ => return Err(Refusal::Malformed),
        }
    }
    let (bastion, code) = (bastion.ok_or(Refusal::Malformed)?, code.ok_or(Refusal::Malformed)?);
    if !valid_authority(&bastion) || !valid_code(&code) {
        return Err(Refusal::Malformed);
    }
    Ok(Link { bastion, code })
}

/// The host and the port of host[:port], an IPv6 address in brackets.
pub fn split_authority(a: &str) -> Option<(&str, Option<u16>)> {
    let (host, port) = if let Some(rest) = a.strip_prefix('[') {
        let end = rest.find(']')?;
        let after = &rest[end + 1..];
        let port = if after.is_empty() { None } else { Some(after.strip_prefix(':')?) };
        (&rest[..end], port)
    } else {
        match a.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (a, None),
        }
    };
    let port = match port {
        Some(p) => Some(p.parse::<u16>().ok().filter(|p| *p != 0)?),
        None => None,
    };
    valid_host(host).then_some((host, port))
}

fn valid_authority(a: &str) -> bool {
    split_authority(a).is_some()
}

/// A host a program may be given: an address, or a DNS name.
pub fn valid_host(h: &str) -> bool {
    if h.parse::<IpAddr>().is_ok() {
        return true;
    }
    !h.is_empty()
        && h.len() <= 253
        && !h.starts_with('-')
        && h.split('.')
            .all(|l| !l.is_empty() && l.len() <= 63 && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}

fn valid_code(c: &str) -> bool {
    c.len() > 4 && c.len() <= 128 && c.starts_with("blc_") && c[4..].bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// What to open, as the bastion answered and the client checked it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Launch {
    pub kind: String,
    pub protocol: String,
    #[serde(default)]
    pub host: Option<String>,
    pub port: u16,
    pub username: String,
    #[serde(default)]
    pub password: Option<String>,
    pub user: String,
    pub asset_name: String,
    pub account_username: String,
}

/// Kinds of launch.
pub const KINDS: [&str; 5] = ["ssh", "sftp", "rdp", "vnc", "database"];

impl Launch {
    /// Checks every field; an empty host becomes the bastion's.
    pub fn checked(mut self, bastion_host: &str) -> Result<Self, Refusal> {
        if !KINDS.contains(&self.kind.as_str()) {
            return Err(Refusal::Invalid("kind"));
        }
        if !self.protocol.bytes().all(|b| b.is_ascii_lowercase()) || self.protocol.is_empty() || self.protocol.len() > 20 {
            return Err(Refusal::Invalid("protocol"));
        }
        let host = match self.host.take().filter(|h| !h.is_empty()) {
            Some(h) => h,
            None => bastion_host.to_string(),
        };
        if !valid_host(&host) {
            return Err(Refusal::Invalid("host"));
        }
        self.host = Some(host);
        if self.port == 0 {
            return Err(Refusal::Invalid("port"));
        }
        if self.kind == "database" {
            // user#account@asset; the token, bdt_ then base64url.
            if !plain(&self.username, 400) {
                return Err(Refusal::Invalid("username"));
            }
            match &self.password {
                Some(p)
                    if p.len() <= 200
                        && p.starts_with("bdt_")
                        && p[4..].bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') => {}
                _ => return Err(Refusal::Invalid("password")),
            }
        } else {
            // A native ticket: 64 characters of base64url.
            if self.username.len() != 64 || !self.username.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
                return Err(Refusal::Invalid("username"));
            }
            if self.password.is_some() {
                return Err(Refusal::Invalid("password"));
            }
        }
        for (v, what) in [
            (&self.user, "user"),
            (&self.asset_name, "asset"),
            (&self.account_username, "account"),
        ] {
            if !plain(v, 300) {
                return Err(Refusal::Invalid(what));
            }
        }
        Ok(self)
    }

    /// The host checked by [`Launch::checked`].
    pub fn host(&self) -> &str {
        self.host.as_deref().unwrap_or_default()
    }
}

/// A value safe to show and to put in one argument or one line of a file:
/// no control character, quote, backquote, pipe, angle bracket, percent or
/// dollar sign, not starting with a dash, at most max bytes.
pub fn plain(v: &str, max: usize) -> bool {
    !v.is_empty()
        && v.len() <= max
        && !v.starts_with('-')
        && !v
            .chars()
            .any(|c| c.is_control() || matches!(c, '"' | '\'' | '`' | '|' | '<' | '>' | '%' | '$' | ';' | '&' | '\\' | '^' | '!'))
}

#[derive(Deserialize)]
struct Problem {
    #[serde(default)]
    code: String,
    #[serde(default)]
    detail: String,
}

/// An error and its causes, on one line.
pub fn chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut cur = e.source();
    while let Some(c) = cur {
        s.push_str(": ");
        s.push_str(&c.to_string());
        cur = c.source();
    }
    s
}

/// Redeems link's code with the bastion at base (https://host[:port]).
pub fn redeem(base: &str, link: &Link) -> Result<Launch, Refusal> {
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(20))
        .redirect(reqwest::redirect::Policy::none())
        .https_only(true)
        .user_agent(concat!("BastionOSClient/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| Refusal::Unreachable(e.to_string()))?;
    let res = client
        .post(format!("{base}/api/v1/launch-codes/redeem"))
        .json(&serde_json::json!({ "code": link.code }))
        .send()
        .map_err(|e| Refusal::Unreachable(chain(&e)))?;
    let status = res.status();
    if status.is_success() {
        let l: Launch = res.json().map_err(|_| Refusal::Unreachable("unexpected answer".into()))?;
        let host = split_authority(&link.bastion).map_or("", |(h, _)| h);
        return l.checked(host);
    }
    let p: Problem = res.json().unwrap_or(Problem {
        code: String::new(),
        detail: String::new(),
    });
    Err(match status.as_u16() {
        401 => Refusal::Expired,
        403 | 404 | 409 => Refusal::Denied(if p.detail.is_empty() { p.code } else { p.detail }),
        _ => Refusal::Unreachable(format!("HTTP {status}")),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CODE: &str = "blc_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    fn ticket() -> String {
        "T".repeat(64)
    }

    #[test]
    fn links() {
        let l = parse_link(&format!("bastionos://launch?bastion=Bastion.Example%3A8443&code={CODE}")).unwrap();
        assert_eq!(
            l,
            Link {
                bastion: "bastion.example:8443".into(),
                code: CODE.into()
            }
        );
        assert!(parse_link(&format!("bastionos://launch?bastion=b.example&code={CODE}&program=calc")).is_err());
        assert!(parse_link(&format!("bastionos://launch?bastion=b.example&bastion=evil.example&code={CODE}")).is_err());
        assert!(parse_link(&format!("bastionos://other?bastion=b.example&code={CODE}")).is_err());
        assert!(parse_link(&format!("https://launch?bastion=b.example&code={CODE}")).is_err());
        assert!(parse_link("bastionos://launch?bastion=b.example&code=blc_a%20b").is_err());
        assert!(parse_link(&format!("bastionos://launch?bastion=-oProxyCommand&code={CODE}")).is_err());
        assert!(parse_link(&format!("bastionos://launch?bastion=b.example:0&code={CODE}")).is_err());
        assert!(parse_link(&format!("bastionos://launch?bastion=b.example/x&code={CODE}")).is_err());
        assert!(parse_link(&format!("bastionos://launch?bastion=[::1]:8443&code={CODE}")).is_ok());
    }

    fn launch(kind: &str) -> Launch {
        Launch {
            kind: kind.into(),
            protocol: "ssh".into(),
            host: None,
            port: 22,
            username: ticket(),
            password: None,
            user: "bob".into(),
            asset_name: "web-01".into(),
            account_username: "root".into(),
        }
    }

    #[test]
    fn answers() {
        assert_eq!(launch("ssh").checked("bastion.example").unwrap().host(), "bastion.example");
        let mut l = launch("ssh");
        l.host = Some("gw.example".into());
        assert_eq!(l.checked("bastion.example").unwrap().host(), "gw.example");
        for bad in [
            Launch {
                kind: "exec".into(),
                ..launch("ssh")
            },
            Launch {
                host: Some("-oProxyCommand=calc".into()),
                ..launch("ssh")
            },
            Launch {
                host: Some("a b".into()),
                ..launch("ssh")
            },
            Launch {
                username: "root".into(),
                ..launch("ssh")
            },
            Launch {
                password: Some("x".into()),
                ..launch("ssh")
            },
            Launch { port: 0, ..launch("ssh") },
            Launch {
                asset_name: "web\"01".into(),
                ..launch("ssh")
            },
            Launch {
                account_username: "root\r\nfull address:s:evil".into(),
                ..launch("rdp")
            },
        ] {
            assert!(bad.clone().checked("bastion.example").is_err(), "{bad:?}");
        }
        let db = Launch {
            kind: "database".into(),
            protocol: "postgresql".into(),
            username: "bob#app_ro@pg-prod".into(),
            password: Some("bdt_abc-DEF_123".into()),
            ..launch("database")
        };
        assert!(db.clone().checked("b.example").is_ok());
        assert!(Launch {
            password: None,
            ..db.clone()
        }
        .checked("b.example")
        .is_err());
        assert!(Launch {
            password: Some("bdt_a|b".into()),
            ..db.clone()
        }
        .checked("b.example")
        .is_err());
        assert!(Launch {
            username: "bob#x@y|calc".into(),
            ..db
        }
        .checked("b.example")
        .is_err());
    }
}
