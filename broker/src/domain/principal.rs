#![allow(dead_code)]
//! 调用者身份。
//!
//! 同机连接的对端 euid 决定 `uid:<n>`；跨机在 M4 之后由 mTLS 证书映射到
//! `cert:<cn>`。broker 侧永远使用连接建立时快照的 principal，不按请求重查。

use anyhow::{bail, Result};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PrincipalKind {
    Uid,
    Cert,
    Client,
    Tcp,
}

impl PrincipalKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Uid => "uid",
            Self::Cert => "cert",
            Self::Client => "client",
            Self::Tcp => "tcp",
        }
    }

    fn parse(value: &str) -> Result<Self> {
        match value {
            "uid" => Ok(Self::Uid),
            "cert" => Ok(Self::Cert),
            "client" => Ok(Self::Client),
            "tcp" => Ok(Self::Tcp),
            other => bail!("未知 principal 类型 {other}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Principal {
    kind: PrincipalKind,
    value: String,
}

impl Principal {
    pub fn new(kind: PrincipalKind, value: impl Into<String>) -> Self {
        Self {
            kind,
            value: value.into(),
        }
    }

    pub fn uid(uid: u32) -> Self {
        Self::new(PrincipalKind::Uid, uid.to_string())
    }

    pub fn parse(text: &str) -> Result<Self> {
        let Some((kind, value)) = text.split_once(':') else {
            bail!("principal 需形如 uid:<n> / cert:<cn> / client:<name>");
        };
        if value.is_empty() {
            bail!("principal {text} 缺少取值");
        }
        let kind = PrincipalKind::parse(kind)?;
        if kind == PrincipalKind::Uid && value.parse::<u32>().is_err() {
            bail!("principal {text} 的 uid 不是非负整数");
        }
        Ok(Self::new(kind, value))
    }

    pub fn kind(&self) -> PrincipalKind {
        self.kind
    }

    pub fn value(&self) -> &str {
        &self.value
    }

    pub fn is_uid(&self) -> bool {
        self.kind == PrincipalKind::Uid
    }
}

impl fmt::Display for Principal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.kind.as_str(), self.value)
    }
}

/// 连接对端 uid → principal。
pub fn peer_to_principal(uid: u32) -> Principal {
    Principal::uid(uid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_all_kinds() {
        for text in ["uid:1001", "cert:alice", "client:ci", "tcp:127.0.0.1"] {
            assert_eq!(Principal::parse(text).unwrap().to_string(), text);
        }
    }

    #[test]
    fn rejects_malformed_input() {
        for text in ["", "uid", "uid:", ":1", "uid:abc", "uid:-1", "root:0"] {
            assert!(Principal::parse(text).is_err(), "{text} 应被拒绝");
        }
    }

    #[test]
    fn uid_principal_prefers_numeric_form() {
        let principal = peer_to_principal(0);
        assert_eq!(principal.to_string(), "uid:0");
        assert!(principal.is_uid());
        assert_eq!(principal, Principal::uid(0));
        assert_ne!(principal, Principal::uid(1));
    }

    #[test]
    fn kinds_are_case_sensitive() {
        assert!(Principal::parse("UID:1").is_err());
        assert!(Principal::parse("Cert:cn").is_err());
    }
}
