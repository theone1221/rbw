#![allow(dead_code)]
//! token/request 的随机值只在这里生成；库里只存 `SHA-256` 哈希。

use rand::RngCore as _;
use sha2::{Digest as _, Sha256};

pub const TOKEN_PREFIX: &str = "sb_";
/// 只有访问凭证会用这个前缀；请求凭证是 `sb_req_`。
const ACCESS_PREFIX: &str = "sb_a_";
pub const REQUEST_PREFIX: &str = "sb_req_";
const TOKEN_BYTES: usize = 32;
const REQUEST_BYTES: usize = 24;
/// 库内主键长度：8 字节只有 64 位，碰撞概率在毫秒级时间戳下不可忽略。
const ID_BYTES: usize = 16;

#[derive(Debug, Clone)]
pub struct IssuedToken {
    pub value: String,
    pub hash: String,
    pub id: String,
}

/// 只生成主键，不带凭证语义。
pub fn new_id() -> String {
    hex(&random_bytes(ID_BYTES))
}

pub fn issue_access_token() -> IssuedToken {
    issue_prefixed(ACCESS_PREFIX, TOKEN_BYTES)
}

pub fn issue_request_token() -> IssuedToken {
    issue_prefixed(REQUEST_PREFIX, REQUEST_BYTES)
}

pub fn hash_token(value: &str) -> String {
    hex(&Sha256::digest(value.as_bytes()))
}

/// 校验呈现格式，避免把明显非法的输入送进数据库。
pub fn looks_like_token(value: &str) -> bool {
    value.strip_prefix(ACCESS_PREFIX).is_some_and(|rest| {
        !rest.is_empty()
            && rest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

pub fn replay_key(principal: &str, value: &str) -> String {
    hash_token(&format!("{principal}\u{1f}{value}"))
}

fn issue_prefixed(prefix: &str, bytes: usize) -> IssuedToken {
    let raw = random_bytes(bytes);
    let value = format!("{prefix}{}", hex(&raw));
    let hash = hash_token(&value);
    IssuedToken {
        value,
        hash,
        id: hex(&random_bytes(ID_BYTES)),
    }
}

fn random_bytes(len: usize) -> Vec<u8> {
    let mut buffer = vec![0_u8; len];
    rand::rng().fill_bytes(&mut buffer);
    buffer
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_format_and_hash() {
        let token = issue_access_token();
        assert!(token.value.starts_with(ACCESS_PREFIX));
        assert!(looks_like_token(&token.value));
        assert_eq!(token.hash, hash_token(&token.value));
        assert_eq!(token.hash.len(), 64);
        assert_eq!(token.id.len(), ID_BYTES * 2);
        assert_eq!(new_id().len(), ID_BYTES * 2);
        assert_ne!(new_id(), new_id());
    }

    #[test]
    fn request_values_are_not_access_tokens() {
        let request = issue_request_token();
        assert!(request.value.starts_with(REQUEST_PREFIX));
        assert!(!looks_like_token(&request.value));
    }

    #[test]
    fn values_are_unique() {
        assert_ne!(issue_access_token().value, issue_access_token().value);
        assert_ne!(issue_access_token().id, issue_access_token().id);
    }

    #[test]
    fn rejects_malformed_tokens() {
        let accept = |value: &str| looks_like_token(value);
        assert!(!accept("sb_"));
        assert!(!accept("sb_a b"));
        assert!(!accept("xx_abc"));
        assert!(!accept(REQUEST_PREFIX));
        assert!(accept(&format!("{ACCESS_PREFIX}Ab-_9")));
    }

    #[test]
    fn replay_key_is_principal_bound() {
        let a = replay_key("uid:1", "sb_x");
        assert_eq!(a, replay_key("uid:1", "sb_x"));
        assert_ne!(a, replay_key("uid:2", "sb_x"));
        assert_ne!(a, replay_key("uid:1", "sb_y"));
    }
}
