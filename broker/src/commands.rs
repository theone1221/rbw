#![allow(dead_code)]
use crate::backend::SecretBackend;
use crate::config::{Config, RuntimeMode, SecretSpec};
use crate::domain::{
    effective_ttl, resolve_grant, Principal, PrincipalKind, SecretRef, SecretValue, Tier,
};
use crate::token;
use anyhow::{bail, Context, Result};
use std::collections::BTreeMap;

/// `backend = "fake"` 时返回的演示值。
pub const DEMO_VALUE: &str = "fake-value";

/// 命令执行的统一上下文。
#[derive(Debug, Clone)]
pub struct CmdContext {
    pub runtime: RuntimeMode,
    pub token_db: std::path::PathBuf,
    pub audit_log: std::path::PathBuf,
    pub backend: String,
    pub socket_path: String,
    pub secrets: BTreeMap<String, SecretSpec>,
}

impl CmdContext {
    pub fn from_config(config: &Config) -> Self {
        Self {
            runtime: config.runtime,
            token_db: config.token_db.clone(),
            audit_log: config.audit_log.clone(),
            backend: config.backend.clone(),
            socket_path: config.socket_path.clone(),
            secrets: config.secrets.clone(),
        }
    }
}

/// 当前进程 principal：Unix 取 euid，其它平台退化为 `client:<user>`。
pub fn local_principal() -> String {
    if let Some(uid) = crate::transport::current_uid() {
        return Principal::uid(uid).to_string();
    }
    let user = std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_else(|_| "unknown".to_owned());
    Principal::new(PrincipalKind::Client, user).to_string()
}

/// 脱敏：只暴露前缀与长度，方便排障又不泄露值。
pub fn mask(value: &str) -> String {
    let prefix: String = value.chars().take(3).collect();
    format!("{prefix}***（{} 字符）", value.chars().count())
}

pub fn token_id(value: &str) -> Result<String> {
    if !token::looks_like_token(value) {
        bail!("token 格式不合法");
    }
    let hash = token::hash_token(value);
    Ok(hash[..16].to_owned())
}

fn tier_of(ctx: &CmdContext, secret: &str) -> Result<Tier> {
    ctx.secrets
        .get(secret)
        .with_context(|| format!("{secret} 不在 secrets 中"))?
        .tier()
}

pub fn describe_socket(config: &Config) -> Result<String> {
    if config.runtime == RuntimeMode::Tcp {
        return Ok("disabled (runtime=tcp)".to_owned());
    }
    let state = crate::transport::path_state(std::path::Path::new(&config.socket_path))?;
    let group = if config.socket_group.is_empty() {
        "-"
    } else {
        config.socket_group.as_str()
    };
    Ok(format!(
        "{} (state={}, group={group})",
        config.socket_path,
        state.as_str()
    ))
}

pub fn inspect(ctx: &CmdContext, secret: &str) -> Result<String> {
    let tier = tier_of(ctx, secret)?;
    Ok(format!(
        "{secret}: tier={tier} approval={} reuse={} max_ttl={}s",
        tier.requires_approval(),
        tier.allows_reuse(),
        tier.max_ttl()
    ))
}

pub fn inspect_all(ctx: &CmdContext) -> Result<String> {
    if ctx.secrets.is_empty() {
        return Ok("（未配置 secret）".to_owned());
    }
    let lines = ctx
        .secrets
        .keys()
        .map(|name| inspect(ctx, name))
        .collect::<Result<Vec<_>>>()?;
    Ok(lines.join("\n"))
}

/// 只读探针：后端状态 + 审计可写 + principal。
pub async fn probe(
    ctx: &CmdContext,
    backend: &dyn SecretBackend,
    audit: &crate::audit::AuditSink,
) -> Result<String> {
    let state = match backend.unlocked().await {
        Ok(true) => "unlocked".to_owned(),
        Ok(false) => "locked".to_owned(),
        Err(error) => {
            let error = crate::error::Error::from(error);
            format!("error({})", error.code().as_str())
        }
    };
    let audit_writable = audit
        .emit("probe", serde_json::json!({"by": local_principal()}))
        .is_ok();
    Ok(format!(
        "backend={} ({state})\naudit={} writable={audit_writable}\nprincipal={}\nruntime={:?}",
        backend.name(),
        audit.path().display(),
        local_principal(),
        ctx.runtime
    ))
}

/// 读取密钥：审计只记元数据，不记值。
pub async fn fetch(
    config: &Config,
    backend: &dyn SecretBackend,
    secret: &str,
    reference: &SecretRef,
    tier: Tier,
) -> Result<SecretValue> {
    let audit = crate::audit::AuditSink::new(config.audit_log.clone());
    let started = std::time::Instant::now();
    let result = backend.get(reference).await;
    let elapsed_ms = started.elapsed().as_millis();
    let mut fields = serde_json::json!({
        "secret": secret,
        "tier": tier.as_str(),
        "principal": local_principal(),
        "target": reference.target(),
        "elapsed_ms": elapsed_ms,
    });
    if let Err(error) = &result {
        let code = crate::error::Error::from(anyhow::anyhow!(error.to_string()));
        fields["error"] = serde_json::json!(code.code().as_str());
    }
    audit.emit("fetch", fields)?;
    result
}

/// 规划一次申请：high 档必须审批；TTL 取 tier 上限截断后的值。
pub fn plan_request(ctx: &CmdContext, secret: &str, requested_ttl: i64) -> Result<String> {
    let tier = tier_of(ctx, secret)?;
    if !tier.requires_approval() {
        bail!("{secret} 为 {tier} 档，无需审批");
    }
    let ttl = effective_ttl(tier, requested_ttl);
    Ok(format!(
        "request {secret}: tier={tier} requested_ttl={requested_ttl}s effective_ttl={ttl}s requester={}",
        local_principal()
    ))
}

/// 审批规划：校验 `approved_ttl` 与 `mode`。
pub fn plan_approval(
    ctx: &CmdContext,
    secret: &str,
    requested_ttl: i64,
    approved: Option<i64>,
    mode: Option<crate::domain::Mode>,
) -> Result<String> {
    let tier = tier_of(ctx, secret)?;
    let grant = resolve_grant(tier, requested_ttl, approved, mode)?;
    Ok(format!(
        "approve {secret}: tier={tier} ttl={}s mode={} approver={}",
        grant.ttl,
        grant.mode.as_str(),
        local_principal()
    ))
}

/// 审计文件的 leak 自检：任何字段都不得是形似 token 的字符串。
pub fn check_audit(ctx: &CmdContext) -> Vec<String> {
    let mut problems = Vec::new();
    let text = std::fs::read_to_string(&ctx.audit_log).unwrap_or_default();
    for line in text.lines() {
        let Ok(record) = serde_json::from_str::<serde_json::Value>(line) else {
            problems.push("无法解析的审计行".to_owned());
            continue;
        };
        let Some(object) = record.as_object() else {
            continue;
        };
        for (key, value) in object {
            let Some(value) = value.as_str() else {
                continue;
            };
            if token::looks_like_token(value) {
                problems.push(format!("字段 {key} 形似 token"));
            }
        }
    }
    problems
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::fake::FakeBackend;

    fn ctx() -> CmdContext {
        let mut secrets = BTreeMap::new();
        for (name, tier) in [("high", "high"), ("low", "low")] {
            secrets.insert(
                name.to_owned(),
                SecretSpec {
                    tier: tier.to_owned(),
                    name: Some(format!("vault:{name}")),
                    ..Default::default()
                },
            );
        }
        CmdContext {
            runtime: RuntimeMode::Tcp,
            token_db: "t.db".into(),
            audit_log: "audit.jsonl".into(),
            backend: "fake".to_owned(),
            socket_path: String::new(),
            secrets,
        }
    }

    fn temp_config(dir: &std::path::Path) -> Config {
        Config {
            token_db: dir.join("t.db"),
            audit_log: dir.join("audit.jsonl"),
            ..Default::default()
        }
    }

    #[test]
    fn mask_keeps_prefix_and_length() {
        let masked = mask("sb_abcdefghij");
        assert!(masked.starts_with("sb_"));
        assert!(masked.ends_with("（13 字符）"));
        assert!(!masked.contains("defghij"));
    }

    #[test]
    fn mask_handles_multibyte() {
        assert!(mask("密钥").ends_with("（2 字符）"));
        assert!(mask("").ends_with("（0 字符）"));
    }

    #[test]
    fn token_id_is_short_and_stable() {
        let value = "sb_a_0123456789abcdef0123456789abcdef";
        assert_eq!(token_id(value).unwrap().len(), 16);
        assert_eq!(token_id(value).unwrap(), token_id(value).unwrap());
        assert!(token_id("nope").is_err());
        assert!(token_id("sb_req_x").is_err());
    }

    #[test]
    fn inspect_reports_policy_without_value() {
        let line = inspect(&ctx(), "high").unwrap();
        assert!(line.contains("tier=high"));
        assert!(line.contains("approval=true"));
        assert!(line.contains("max_ttl=300s"));
        assert!(inspect(&ctx(), "missing").is_err());
    }

    #[test]
    fn inspect_all_lists_every_secret() {
        let all = inspect_all(&ctx()).unwrap();
        assert_eq!(all.lines().count(), 2);
        assert!(all.contains("tier=low"));

        let empty = CmdContext {
            secrets: BTreeMap::new(),
            ..ctx()
        };
        assert!(inspect_all(&empty).unwrap().contains("未配置"));
    }

    #[test]
    fn plan_request_only_for_high() {
        let plan = plan_request(&ctx(), "high", 10_000).unwrap();
        assert!(plan.contains("effective_ttl=300s"));
        assert!(plan_request(&ctx(), "low", 60).is_err());
        assert!(plan_request(&ctx(), "missing", 60).is_err());
    }

    #[test]
    fn plan_approval_rejects_ttl_escalation() {
        let plan = plan_approval(&ctx(), "high", 120, Some(60), None).unwrap();
        assert!(plan.contains("ttl=60s"));
        assert!(plan.contains("mode=single"));
        assert!(plan_approval(&ctx(), "high", 120, Some(600), None).is_err());
    }

    #[tokio::test]
    async fn probe_reports_backend_and_writes_audit() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = ctx();
        ctx.audit_log = dir.path().join("audit.jsonl");
        let audit = crate::audit::AuditSink::new(ctx.audit_log.clone());
        let output = probe(&ctx, &FakeBackend::unlocked_with("v"), &audit)
            .await
            .unwrap();
        assert!(output.contains("backend=fake (unlocked)"));
        assert!(output.contains("writable=true"));
        assert!(std::fs::read_to_string(&ctx.audit_log)
            .unwrap()
            .contains("probe"));

        let output = probe(&ctx, &FakeBackend::locked(), &audit).await.unwrap();
        assert!(output.contains("(locked)"));
    }

    #[tokio::test]
    async fn fetch_audits_metadata_without_value() {
        let dir = tempfile::tempdir().unwrap();
        let config = temp_config(dir.path());
        let reference = SecretRef {
            name: "vault:demo".to_owned(),
            uuid: None,
            folder: None,
            field: None,
        };
        let value = fetch(
            &config,
            &FakeBackend::unlocked_with("s3cr3t"),
            "demo",
            &reference,
            Tier::Low,
        )
        .await
        .unwrap();
        assert_eq!(value.expose(), "s3cr3t");
        let log = std::fs::read_to_string(&config.audit_log).unwrap();
        assert!(log.contains("\"secret\":\"demo\""));
        assert!(!log.contains("s3cr3t"));

        let error = fetch(
            &config,
            &FakeBackend::locked(),
            "demo",
            &reference,
            Tier::Low,
        )
        .await;
        assert!(error.is_err());
        let log = std::fs::read_to_string(&config.audit_log).unwrap();
        assert!(log.contains("locked"));
    }

    #[test]
    fn check_audit_flags_token_shaped_values() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("audit.jsonl");
        std::fs::write(&log, "{\"event\":\"a\",\"secret\":\"high\"}\n").unwrap();
        let mut ctx = ctx();
        ctx.audit_log = log.clone();
        assert_eq!(check_audit(&ctx), Vec::<String>::new());

        std::fs::write(
            &log,
            "{\"event\":\"b\",\"secret\":\"high\",\"by\":\"sb_a_AAAA\"}\n",
        )
        .unwrap();
        assert_ne!(check_audit(&ctx), Vec::<String>::new());

        std::fs::write(&log, "not json\n").unwrap();
        assert_ne!(check_audit(&ctx), Vec::<String>::new());
    }

    #[test]
    fn describe_socket_reflects_runtime() {
        assert!(describe_socket(&Config::default())
            .unwrap()
            .contains("disabled"));
    }

    #[test]
    fn local_principal_matches_platform() {
        let principal = local_principal();
        if cfg!(unix) {
            assert!(principal.starts_with("uid:"), "{principal}");
        } else {
            assert!(principal.starts_with("client:"), "{principal}");
        }
        assert!(Principal::parse(&principal).is_ok());
    }
}
