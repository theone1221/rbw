#![allow(dead_code)]
use super::SecretBackend;
use crate::domain::{SecretRef, SecretValue};
use anyhow::{bail, Context, Result};
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;

/// 通过外部 CLI 取密钥（对拍用，参考上游 `rbw` 1.15.0 的参数形态）。
///
/// 只在显式 `backend = "cli"` 时启用；新线的默认路径不依赖它。
#[derive(Debug, Clone)]
pub struct CliBackend {
    bin: PathBuf,
    timeout: Duration,
}

impl CliBackend {
    pub fn new(bin: impl Into<PathBuf>, timeout_ms: u64) -> Self {
        Self {
            bin: bin.into(),
            timeout: Duration::from_millis(timeout_ms.max(1)),
        }
    }

    pub fn get_args(secret: &SecretRef) -> Vec<String> {
        let mut args = vec!["get".to_owned()];
        if let Some(folder) = &secret.folder {
            args.push("--folder".to_owned());
            args.push(folder.clone());
        }
        if let Some(field) = &secret.field {
            args.push("--field".to_owned());
            args.push(field.clone());
        }
        args.push(secret.target().to_owned());
        args
    }
}

#[async_trait::async_trait]
impl SecretBackend for CliBackend {
    fn name(&self) -> &'static str {
        "cli"
    }

    async fn unlocked(&self) -> Result<bool> {
        let mut command = Command::new(&self.bin);
        command
            .arg("unlocked")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let status = tokio::time::timeout(self.timeout, command.status())
            .await
            .context("unlocked 超时")??;
        Ok(status.success())
    }

    async fn get(&self, secret: &SecretRef) -> Result<SecretValue> {
        if !self.unlocked().await? {
            bail!("后端未解锁");
        }

        let mut command = Command::new(&self.bin);
        command
            .args(Self::get_args(secret))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let output = tokio::time::timeout(self.timeout, command.output())
            .await
            .context("get 超时")??;
        if !output.status.success() {
            bail!("get 失败（exit={}）", output.status);
        }

        let value = String::from_utf8_lossy(&output.stdout)
            .trim_end_matches(['\r', '\n'])
            .to_owned();
        if value.is_empty() {
            bail!("get 返回为空");
        }
        Ok(SecretValue::new(value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret() -> SecretRef {
        SecretRef {
            name: "demo".to_owned(),
            uuid: None,
            folder: Some("infra".to_owned()),
            field: Some("password".to_owned()),
        }
    }

    #[test]
    fn builds_get_args_with_folder_and_field() {
        assert_eq!(
            CliBackend::get_args(&secret()),
            vec!["get", "--folder", "infra", "--field", "password", "demo"]
        );
    }

    #[test]
    fn uuid_takes_precedence_over_name() {
        let mut reference = secret();
        reference.uuid = Some("uuid-1".to_owned());
        assert_eq!(
            CliBackend::get_args(&reference),
            vec!["get", "--folder", "infra", "--field", "password", "uuid-1"]
        );
    }

    #[test]
    fn omits_optional_flags() {
        let reference = SecretRef {
            name: "demo".to_owned(),
            uuid: None,
            folder: None,
            field: None,
        };
        assert_eq!(CliBackend::get_args(&reference), vec!["get", "demo"]);
    }

    #[tokio::test]
    async fn missing_binary_reports_upstream_failure() {
        let backend = CliBackend::new("rbw-does-not-exist-xyz", 500);
        let error = backend.get(&secret()).await.unwrap_err();
        assert_ne!(
            crate::error::Error::from(error).code(),
            crate::error::ErrorCode::Locked
        );
    }
}
