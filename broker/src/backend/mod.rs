#![allow(dead_code)]
#[cfg(any(test, debug_assertions))]
pub mod fake;

pub mod cli;

use crate::domain::{SecretRef, SecretValue};
use anyhow::Result;
use std::sync::Arc;

#[async_trait::async_trait]
pub trait SecretBackend: Send + Sync {
    fn name(&self) -> &'static str;
    /// 后端是否已解锁；不读取任何密钥。
    async fn unlocked(&self) -> Result<bool>;
    async fn get(&self, secret: &SecretRef) -> Result<SecretValue>;
}

pub type BackendHandle = Arc<dyn SecretBackend>;

/// 把后端错误收口到统一的 `crate::error::Error`。
pub fn normalize(error: anyhow::Error) -> crate::error::Error {
    crate::error::Error::from(error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_keeps_error_classification() {
        let normalized = normalize(anyhow::anyhow!("后端未解锁"));
        assert_eq!(normalized.code(), crate::error::ErrorCode::Locked);
    }
}
