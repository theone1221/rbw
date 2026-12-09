#![allow(dead_code)]
use super::SecretBackend;
use crate::domain::{SecretRef, SecretValue};
use anyhow::{bail, Result};

pub use crate::commands::DEMO_VALUE;

/// 测试与本地开发用后端：不依赖任何外部进程。
///
/// 发布构建同样编入，供 `serve` smoke 与示例配置使用；它不读取任何真实密钥。
#[derive(Clone)]
pub struct FakeBackend {
    unlocked: bool,
    value: Option<String>,
}

impl FakeBackend {
    pub fn unlocked_with(value: &str) -> Self {
        Self {
            unlocked: true,
            value: Some(value.to_owned()),
        }
    }

    #[allow(dead_code)]
    pub fn locked() -> Self {
        Self {
            unlocked: false,
            value: None,
        }
    }
}

#[async_trait::async_trait]
impl SecretBackend for FakeBackend {
    fn name(&self) -> &'static str {
        "fake"
    }

    async fn unlocked(&self) -> Result<bool> {
        Ok(self.unlocked)
    }

    async fn get(&self, secret: &SecretRef) -> Result<SecretValue> {
        if !self.unlocked {
            bail!("后端未解锁");
        }
        match &self.value {
            Some(value) => Ok(SecretValue::new(value.clone())),
            None => bail!("secret {} 不存在", secret.target()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference() -> SecretRef {
        SecretRef {
            name: "demo".to_owned(),
            uuid: None,
            folder: None,
            field: None,
        }
    }

    #[tokio::test]
    async fn returns_configured_value() {
        let backend = FakeBackend::unlocked_with("v");
        assert!(backend.unlocked().await.unwrap());
        assert_eq!(backend.get(&reference()).await.unwrap().expose(), "v");
        assert_eq!(backend.name(), "fake");
    }

    #[tokio::test]
    async fn locked_backend_refuses() {
        let backend = FakeBackend::locked();
        assert!(!backend.unlocked().await.unwrap());
        let error = backend.get(&reference()).await.unwrap_err();
        assert_eq!(
            crate::error::Error::from(error).code(),
            crate::error::ErrorCode::Locked
        );
    }
}
