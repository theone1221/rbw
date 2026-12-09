#![allow(dead_code)]
use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// 默认端口。与 `feat/broker-v0.1` 的 8890 不同：新线直接从 8891 起步，
/// 避免与旧部署（显式写 8890 的配置）抢端口。
pub const DEFAULT_PORT: u16 = 8891;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RuntimeMode {
    /// 默认：只监听 TCP loopback。
    #[default]
    Tcp,
    /// 强化：Unix socket + `SO_PEERCRED`，TCP 只保留 `/health`。
    UnixSocket,
}

/// 单个逻辑密钥的定位信息。
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SecretSpec {
    pub tier: String,
    /// 后端中的名称；建议带 `vault:` 前缀，未写则按逻辑名处理。
    pub name: Option<String>,
    pub uuid: Option<String>,
    pub folder: Option<String>,
    pub field: Option<String>,
}

impl SecretSpec {
    pub fn name_for<'a>(&'a self, logical_name: &'a str) -> &'a str {
        self.name
            .as_deref()
            .unwrap_or(logical_name)
            .strip_prefix("vault:")
            .unwrap_or_else(|| self.name.as_deref().unwrap_or(logical_name))
    }

    fn has_locator(&self) -> bool {
        [&self.name, &self.uuid, &self.folder]
            .into_iter()
            .any(|part| part.as_deref().is_some_and(|value| !value.is_empty()))
    }

    pub fn tier(&self) -> Result<crate::domain::Tier> {
        crate::domain::Tier::parse(&self.tier)
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub bind: String,
    pub port: u16,
    pub token_db: PathBuf,
    pub audit_log: PathBuf,
    pub runtime: RuntimeMode,
    pub socket_path: String,
    pub socket_mode: String,
    pub socket_group: String,
    pub backend: String,
    pub backend_bin: String,
    pub backend_timeout_ms: u64,
    pub secrets: BTreeMap<String, SecretSpec>,
    /// 供示例配置写注释；未知字段仍然会被拒绝。
    pub comment: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1".to_owned(),
            port: DEFAULT_PORT,
            token_db: PathBuf::from("rbw-broker.db"),
            audit_log: PathBuf::from("audit.jsonl"),
            runtime: RuntimeMode::default(),
            socket_path: String::new(),
            socket_mode: "0660".to_owned(),
            socket_group: String::new(),
            backend: "fake".to_owned(),
            backend_bin: "rbw".to_owned(),
            backend_timeout_ms: 5_000,
            secrets: BTreeMap::new(),
            comment: None,
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("读取配置失败: {}", path.display()))?;
        let cfg: Self = serde_json::from_str(&raw)
            .with_context(|| format!("解析配置失败: {}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        if self.bind.is_empty() {
            bail!("bind 不能为空");
        }
        if self.port == 0 {
            bail!("port 不能为 0");
        }
        if self.token_db.as_os_str().is_empty() {
            bail!("token_db 不能为空");
        }
        if self.audit_log.as_os_str().is_empty() {
            bail!("audit_log 不能为空");
        }
        if !matches!(self.backend.as_str(), "fake" | "cli") {
            bail!("backend 只支持 fake / cli，得到 {}", self.backend);
        }
        if self.backend_timeout_ms == 0 {
            bail!("backend_timeout_ms 不能为 0");
        }
        self.validate_socket()?;
        self.validate_secrets()?;
        Ok(())
    }

    fn validate_socket(&self) -> Result<()> {
        if !matches!(self.socket_mode.as_str(), "0600" | "0660") {
            bail!("socket_mode 只支持 0600 / 0660，得到 {}", self.socket_mode);
        }
        match self.runtime {
            RuntimeMode::Tcp => {
                if !self.socket_path.is_empty() {
                    bail!("runtime=tcp 时不要设置 socket_path");
                }
                if !self.socket_group.is_empty() {
                    bail!("runtime=tcp 时不要设置 socket_group");
                }
            }
            RuntimeMode::UnixSocket => {
                if self.socket_path.is_empty() {
                    bail!("runtime=unix-socket 必须设置 socket_path");
                }
                let path = Path::new(&self.socket_path);
                #[cfg(unix)]
                if !path.is_absolute() {
                    bail!("socket_path 必须是绝对路径：{}", self.socket_path);
                }
                #[cfg(not(unix))]
                if !self.socket_path.starts_with('/') {
                    bail!("socket_path 必须写成 Unix 绝对路径：{}", self.socket_path);
                }
                if self.socket_path.len() > SOCKET_PATH_MAX {
                    bail!(
                        "socket_path 超过 {} 字节：{}",
                        SOCKET_PATH_MAX,
                        self.socket_path
                    );
                }
                if path.file_name().is_none() || self.socket_path.ends_with('/') {
                    bail!("socket_path 必须指向文件：{}", self.socket_path);
                }
            }
        }
        Ok(())
    }

    fn validate_secrets(&self) -> Result<()> {
        for (name, spec) in &self.secrets {
            if name.is_empty() {
                bail!("secrets 里存在空名称");
            }
            spec.tier().with_context(|| format!("{name}: tier 非法"))?;
            if !spec.has_locator() {
                bail!("{name}: 需要 name / uuid / folder 中至少一个");
            }
            if spec.field.as_deref().is_some_and(str::is_empty) {
                bail!("{name}: field 不能为空字符串");
            }
            if spec.uuid.as_deref().is_some_and(str::is_empty) {
                bail!("{name}: uuid 不能为空字符串");
            }
        }
        Ok(())
    }

    pub fn secret(&self, name: &str) -> Option<&SecretSpec> {
        self.secrets.get(name)
    }

    pub fn secret_names(&self) -> BTreeSet<&str> {
        self.secrets.keys().map(String::as_str).collect()
    }
}

/// `sockaddr_un.sun_path` 的常见上限（Linux 108，含结尾 NUL）。
pub const SOCKET_PATH_MAX: usize = 107;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid_and_use_8891() {
        let cfg = Config::default();
        assert_eq!(cfg.port, 8891);
        assert_eq!(cfg.runtime, RuntimeMode::Tcp);
        assert_eq!(cfg.socket_path, "");
        cfg.validate().unwrap();
    }

    #[test]
    fn empty_json_uses_defaults() {
        let cfg: Config = serde_json::from_str("{}").unwrap();
        assert_eq!(cfg.bind, "127.0.0.1");
        assert_eq!(cfg.port, DEFAULT_PORT);
        assert_eq!(cfg.backend, "fake");
        cfg.validate().unwrap();
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let error = serde_json::from_str::<Config>(r#"{"prot":8891}"#).unwrap_err();
        assert!(error.to_string().contains("prot"), "{error}");
    }

    #[test]
    fn example_config_parses() {
        let raw = include_str!("../config.example.json");
        let cfg: Config = serde_json::from_str(raw).unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.port, DEFAULT_PORT);
        assert_eq!(cfg.secret_names().len(), 2);
    }

    #[test]
    fn socket_mode_only_accepts_0600_or_0660() {
        for mode in ["0600", "0660"] {
            let cfg = Config {
                socket_mode: mode.to_owned(),
                ..Default::default()
            };
            cfg.validate().unwrap();
        }
        for mode in ["0644", "0666", "600", "0660 ", ""] {
            let cfg = Config {
                socket_mode: mode.to_owned(),
                ..Default::default()
            };
            assert!(cfg.validate().is_err(), "{mode:?} 应被拒绝");
        }
    }

    #[test]
    fn unix_socket_requires_absolute_path() {
        let base = Config {
            runtime: RuntimeMode::UnixSocket,
            ..Default::default()
        };
        let missing = base.clone();
        assert!(missing.validate().is_err());

        let relative = Config {
            socket_path: "run/broker.sock".to_owned(),
            ..base.clone()
        };
        assert!(relative.validate().is_err());

        let ok = Config {
            socket_path: "/run/rbw-broker/broker.sock".to_owned(),
            ..base.clone()
        };
        ok.validate().unwrap();

        let too_long = Config {
            socket_path: format!("/run/{}", "a".repeat(SOCKET_PATH_MAX)),
            ..base.clone()
        };
        assert!(too_long.validate().is_err());

        let dir_only = Config {
            socket_path: "/run/rbw-broker/".to_owned(),
            ..base
        };
        assert!(dir_only.validate().is_err());
    }

    #[test]
    fn tcp_mode_rejects_socket_options() {
        let cfg = Config {
            socket_path: "/run/broker.sock".to_owned(),
            ..Default::default()
        };
        assert!(cfg.validate().is_err());

        let cfg = Config {
            socket_group: "broker".to_owned(),
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn parses_secret_specs_and_rejects_bad_tier() {
        let cfg: Config = serde_json::from_str(
            r#"{"secrets":{"demo":{"tier":"low","name":"vault:demo-readonly","field":"password"}}}"#,
        )
        .unwrap();
        let spec = cfg.secret("demo").unwrap();
        assert_eq!(spec.name_for("demo"), "demo-readonly");
        cfg.validate().unwrap();

        let cfg: Config = serde_json::from_str(r#"{"secrets":{"bad":{"tier":"weird"}}}"#).unwrap();
        assert!(cfg.validate().is_err());

        let cfg: Config = serde_json::from_str(r#"{"secrets":{"bad":{"tier":"low"}}}"#).unwrap();
        assert!(cfg.validate().is_err(), "缺少定位字段应被拒绝");
    }

    #[test]
    fn secret_specs_reject_empty_optionals() {
        let cfg: Config =
            serde_json::from_str(r#"{"secrets":{"bad":{"tier":"low","field":""}}}"#).unwrap();
        assert!(cfg.validate().is_err());

        let cfg: Config =
            serde_json::from_str(r#"{"secrets":{"bad":{"tier":"low","uuid":""}}}"#).unwrap();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn rejects_invalid_fields() {
        for cfg in [
            Config {
                port: 0,
                ..Default::default()
            },
            Config {
                bind: String::new(),
                ..Default::default()
            },
            Config {
                token_db: PathBuf::new(),
                ..Default::default()
            },
            Config {
                audit_log: PathBuf::new(),
                ..Default::default()
            },
            Config {
                backend: "rbw-agent".to_owned(),
                ..Default::default()
            },
            Config {
                backend_timeout_ms: 0,
                ..Default::default()
            },
        ] {
            assert!(cfg.validate().is_err(), "{cfg:?} 应被拒绝");
        }
    }

    #[test]
    fn loads_valid_json_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        std::fs::write(
            &path,
            r#"{"bind":"127.0.0.1","port":18895,"token_db":"/tmp/t.db","audit_log":"/tmp/a.log","backend":"cli"}"#,
        )
        .unwrap();
        let cfg = Config::load(&path).unwrap();
        assert_eq!(cfg.port, 18895);
        assert_eq!(cfg.backend, "cli");
    }

    #[test]
    fn rejects_invalid_json_and_missing_file() {
        let dir = tempfile::tempdir().unwrap();
        let bad = dir.path().join("bad.json");
        std::fs::write(&bad, "{not json").unwrap();
        assert!(Config::load(&bad).is_err());
        assert!(Config::load(&dir.path().join("missing.json")).is_err());
    }
}
