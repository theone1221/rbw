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
    /// `backend = "http"` 时 sidecar 的根地址，如 `http://127.0.0.1:8877`。
    pub backend_url: String,
    /// 存放 sidecar 共享 token 的**环境变量名**，不是 token 本身。
    pub backend_token_env: String,
    /// ntfy 实例根地址，如 `https://ntfy.sh`；空表示不启用通知。
    pub ntfy_base: String,
    /// ntfy 主题；只允许 `[A-Za-z0-9_-]`。
    pub ntfy_topic: String,
    /// 存放 ntfy token 的环境变量名，可空（公开主题不需要）。
    pub ntfy_token_env: String,
    /// 管理端 principal，如 `uid:0`；空表示不做管理端校验（M3 之前）。
    pub admin_principal: String,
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
            backend_url: String::new(),
            backend_token_env: String::new(),
            ntfy_base: String::new(),
            ntfy_topic: String::new(),
            ntfy_token_env: String::new(),
            admin_principal: String::new(),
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
        if !matches!(self.backend.as_str(), "fake" | "cli" | "http") {
            bail!("backend 只支持 fake / cli / http，得到 {}", self.backend);
        }
        if self.backend_timeout_ms == 0 {
            bail!("backend_timeout_ms 不能为 0");
        }
        self.validate_backend()?;
        self.validate_notify()?;
        self.validate_admin()?;
        self.validate_socket()?;
        self.validate_secrets()?;
        Ok(())
    }

    /// `http` 后端需要 sidecar 地址与环境变量名；其它后端不允许顺手写上，
    /// 否则配置里躺着"看起来生效"的字段最容易被误读。
    fn validate_backend(&self) -> Result<()> {
        if self.backend == "http" {
            return self.validate_http_backend();
        }
        if !self.backend_url.is_empty() {
            bail!("backend={} 时不要设置 backend_url", self.backend);
        }
        if !self.backend_token_env.is_empty() {
            bail!("backend={} 时不要设置 backend_token_env", self.backend);
        }
        Ok(())
    }

    fn validate_http_backend(&self) -> Result<()> {
        if self.backend_url.is_empty() {
            bail!("backend=http 必须设置 backend_url");
        }
        let parsed = parse_http_url(&self.backend_url)?;
        if !matches!(parsed.scheme(), "http" | "https") {
            bail!("backend_url 只支持 http/https：{}", self.backend_url);
        }
        if parsed.host_str().is_none_or(str::is_empty) {
            bail!("backend_url 缺少主机：{}", self.backend_url);
        }
        if self.backend_token_env.is_empty() {
            bail!("backend=http 必须设置 backend_token_env（存放共享 token 的环境变量名）");
        }
        Ok(())
    }

    /// 通知要么整组配置，要么整组为空。
    fn validate_notify(&self) -> Result<()> {
        if self.ntfy_base.is_empty() && self.ntfy_topic.is_empty() {
            if !self.ntfy_token_env.is_empty() {
                bail!("未启用通知时不要设置 ntfy_token_env");
            }
            return Ok(());
        }
        if self.ntfy_base.is_empty() {
            bail!("启用 ntfy 时 ntfy_base 不能为空");
        }
        if self.ntfy_topic.is_empty() {
            bail!("启用 ntfy 时 ntfy_topic 不能为空");
        }
        let parsed = parse_http_url(&self.ntfy_base)?;
        if !matches!(parsed.scheme(), "http" | "https") {
            bail!("ntfy_base 只支持 http/https：{}", self.ntfy_base);
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            bail!("ntfy_base 不得内嵌凭据，请用 ntfy_token_env");
        }
        if !self
            .ntfy_topic
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            bail!(
                "ntfy_topic 只允许字母、数字、`-` 与 `_`：{}",
                self.ntfy_topic
            );
        }
        Ok(())
    }

    fn validate_admin(&self) -> Result<()> {
        if self.admin_principal.is_empty() {
            return Ok(());
        }
        crate::domain::Principal::parse(&self.admin_principal)
            .with_context(|| format!("admin_principal 非法: {}", self.admin_principal))?;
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

/// 解析 http(s) 地址。`reqwest::Url` 只在 `reqwest` 可用时才依赖得到，
/// 这里用它的 `Url` 类型保持与后端/通知模块一致。
fn parse_http_url(value: &str) -> Result<reqwest::Url> {
    reqwest::Url::parse(value).with_context(|| format!("不是合法 URL：{value}"))
}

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
    fn http_backend_fields_are_checked_together() {
        // 缺 URL / 缺 token env 都必须报错。
        for cfg in [
            Config {
                backend: "http".to_owned(),
                ..Default::default()
            },
            Config {
                backend: "http".to_owned(),
                backend_url: "http://127.0.0.1:9".to_owned(),
                ..Default::default()
            },
        ] {
            assert!(cfg.validate().is_err(), "{cfg:?} 应被拒绝");
        }

        // 完整配置才允许通过。
        let ok = Config {
            backend: "http".to_owned(),
            backend_url: "http://127.0.0.1:9".to_owned(),
            backend_token_env: "RBW_SIDECAR_TOKEN".to_owned(),
            ..Default::default()
        };
        ok.validate().unwrap();

        // 非 http 后端不允许顺手写上 http 专用字段。
        for cfg in [
            Config {
                backend_url: "http://127.0.0.1:9".to_owned(),
                ..Default::default()
            },
            Config {
                backend_token_env: "X".to_owned(),
                ..Default::default()
            },
        ] {
            assert!(cfg.validate().is_err(), "{cfg:?} 应被拒绝");
        }

        // URL 必须是 http(s) 且有主机。
        for url in ["ftp://127.0.0.1:9", "not a url"] {
            let cfg = Config {
                backend: "http".to_owned(),
                backend_url: url.to_owned(),
                backend_token_env: "X".to_owned(),
                ..Default::default()
            };
            assert!(cfg.validate().is_err(), "{url} 应被拒绝");
        }

        // 空主机：url crate 把它解析成 host = Some("")，所以必须单独判空。
        let cfg = Config {
            backend: "http".to_owned(),
            backend_url: "http://:9".to_owned(),
            backend_token_env: "X".to_owned(),
            ..Default::default()
        };
        assert!(cfg.validate().is_err(), "空主机应被拒绝");
    }

    #[test]
    fn notify_fields_are_checked_together() {
        // 只配一半必须报错，避免"看起来生效"。
        for cfg in [
            Config {
                ntfy_base: "https://ntfy.sh".to_owned(),
                ..Default::default()
            },
            Config {
                ntfy_topic: "rbw".to_owned(),
                ..Default::default()
            },
            Config {
                ntfy_token_env: "TOKEN".to_owned(),
                ..Default::default()
            },
        ] {
            assert!(cfg.validate().is_err(), "{cfg:?} 应被拒绝");
        }

        let ok = Config {
            ntfy_base: "https://ntfy.sh".to_owned(),
            ntfy_topic: "rbw-broker_1".to_owned(),
            ..Default::default()
        };
        ok.validate().unwrap();

        // base 内嵌凭据、topic 含路径字符都必须拒绝。
        assert!(Config {
            ntfy_base: "https://user:pw@ntfy.sh".to_owned(),
            ntfy_topic: "rbw".to_owned(),
            ..Default::default()
        }
        .validate()
        .is_err());
        for topic in ["a/b", "a b", "a?b", ""] {
            assert!(
                Config {
                    ntfy_base: "https://ntfy.sh".to_owned(),
                    ntfy_topic: topic.to_owned(),
                    ..Default::default()
                }
                .validate()
                .is_err(),
                "{topic:?} 应被拒绝"
            );
        }
    }

    #[test]
    fn admin_principal_must_parse() {
        assert!(Config {
            admin_principal: "uid:0".to_owned(),
            ..Default::default()
        }
        .validate()
        .is_ok());
        // 空值表示"不开放管理端"，是合法配置。
        assert!(Config::default().validate().is_ok());
        for bad in ["root", "uid:", "uid:abc", "0"] {
            assert!(
                Config {
                    admin_principal: bad.to_owned(),
                    ..Default::default()
                }
                .validate()
                .is_err(),
                "{bad:?} 应被拒绝"
            );
        }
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
