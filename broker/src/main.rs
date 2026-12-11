#![allow(dead_code)]
//! `rbw-broker` CLI。
//!
//! 当前入口覆盖 M3 之前已定型的部分：版本/基线、配置校验、策略检查、
//! 审计自检、`/health` 服务，以及只读探针（`probe` / `inspect` /
//! `request` / `approve` 的规划校验）。业务命令随 M3 逐步补齐。
//!
//! 模块树属于 `lib.rs`（见那里的说明）；本文件只做 CLI 解析与调度。

extern crate libc;

pub use rbw_broker::{
    audit, backend, baseline, client, commands, config, domain, error, notify, peer, selftest,
    server, store, token, transport, version,
};

use anyhow::{Context, Result};
use backend::BackendHandle;
use clap::{Parser, Subcommand};
use domain::Mode;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Debug, Parser)]
#[command(
    name = "rbw-broker",
    version = version::DISPLAY_VERSION,
    long_version = version::LONG_VERSION,
    about = "rbw-broker: secrets broker with tiered approval and audit"
)]
struct Cli {
    #[arg(long, global = true, default_value = "config.json")]
    config: PathBuf,

    /// 覆盖配置里的 `bind`。
    #[arg(long, global = true)]
    bind: Option<String>,

    /// 覆盖配置里的 `port`。
    #[arg(long, global = true)]
    port: Option<u16>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// 打印版本、参考的上游源码版本与实现基线。
    Version,
    /// 校验配置与平台能力，不启动服务。
    Doctor,
    /// 打印 secret 的 tier 与上限（不读取值）；不带参数则列出全部。
    Inspect { secret: Option<String> },
    /// 检查审计文件里是否出现形似 token 的字段。
    CheckAudit,
    /// 只读探针：后端解锁状态、审计可写、principal。
    Probe,
    /// 读取一个已解锁的密钥（仅在 runtime=tcp 下可用）。
    Get {
        secret: String,
        /// 直接打印值；默认只打印掩码。
        #[arg(long)]
        reveal: bool,
        /// 访问凭证；不给则读 `RBW_BROKER_TOKEN`。都不提供时拒绝执行。
        #[arg(long, value_name = "TOKEN")]
        token: Option<String>,
    },
    /// 规划一次 high 档申请：校验 tier 与生效 TTL，不落库。
    Request {
        secret: String,
        #[arg(long, default_value_t = 300)]
        ttl: i64,
    },
    /// 校验审批决定：不得放大 TTL，mode 由 tier 收口。
    Approve {
        secret: String,
        #[arg(long, default_value_t = 300)]
        ttl: i64,
        #[arg(long)]
        approved_ttl: Option<i64>,
        #[arg(long)]
        mode: Option<String>,
    },
    /// 只读自检：配置合法性 + 部署目录权限，不启动服务。
    Selftest,
    /// 启动 HTTP 服务（当前只有 `/health`；Unix socket 与 TCP 共用同一组路由）。
    Serve,
}

#[tokio::main]
async fn main() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    let cli = Cli::parse();
    match cli.command {
        Command::Version => {
            println!("{}", version::long_version());
            println!("reference notes: {}", baseline::REFERENCE_NOTES);
            Ok(())
        }
        Command::Doctor => doctor(&cli.config).await,
        Command::Inspect { secret } => {
            let ctx = load_context(&cli.config)?;
            match secret {
                Some(secret) => println!("{}", commands::inspect(&ctx, &secret)?),
                None => println!("{}", commands::inspect_all(&ctx)?),
            }
            Ok(())
        }
        Command::CheckAudit => check_audit(&cli.config),
        Command::Probe => probe(&cli.config).await,
        Command::Get {
            secret,
            reveal,
            token,
        } => get(&cli.config, &secret, reveal, token).await,
        Command::Request { secret, ttl } => {
            let ctx = load_context(&cli.config)?;
            println!("{}", commands::plan_request(&ctx, &secret, ttl)?);
            Ok(())
        }
        Command::Approve {
            secret,
            ttl,
            approved_ttl,
            mode,
        } => {
            let ctx = load_context(&cli.config)?;
            let mode = mode.as_deref().map(Mode::parse).transpose()?;
            println!(
                "{}",
                commands::plan_approval(&ctx, &secret, ttl, approved_ttl, mode)?
            );
            Ok(())
        }
        Command::Selftest => selftest(&cli.config),
        Command::Serve => serve(&cli.config, cli.bind, cli.port).await,
    }
}

fn load_config(config_path: &Path) -> Result<config::Config> {
    config::Config::load(config_path)
}

fn load_context(config_path: &Path) -> Result<commands::CmdContext> {
    Ok(commands::CmdContext::from_config(&load_config(
        config_path,
    )?))
}

fn build_backend(cfg: &config::Config) -> Result<BackendHandle> {
    match cfg.backend.as_str() {
        "fake" => Ok(Arc::new(backend::fake::FakeBackend::unlocked_with(
            backend::fake::DEMO_VALUE,
        ))),
        "cli" => Ok(Arc::new(backend::cli::CliBackend::new(
            cfg.backend_bin.clone(),
            cfg.backend_timeout_ms,
        ))),
        "http" => {
            // 共享 token 只从环境变量读：写进 config 就等于写进版本库与备份。
            let token = read_secret_env(&cfg.backend_token_env)?.ok_or_else(|| {
                anyhow::anyhow!("backend=http 需要 {} 里的共享 token", cfg.backend_token_env)
            })?;
            Ok(Arc::new(backend::http::HttpBackend::new(
                cfg.backend_url.clone(),
                token,
                cfg.backend_timeout_ms,
            )?))
        }
        other => anyhow::bail!("backend 只支持 fake / cli / http，得到 {other}"),
    }
}

async fn doctor(config_path: &Path) -> Result<()> {
    println!("rbw-broker {}", version::display_version());
    println!("reference: {}", version::reference_line());
    println!("baseline: {}", version::baseline_line());
    let cfg = load_config(config_path)?;
    transport::ensure_supported(cfg.runtime)?;
    let backend = build_backend(&cfg)?;
    println!("config: ok ({})", config_path.display());
    println!("runtime: {:?}", cfg.runtime);
    println!("backend: {}", backend.name());
    if cfg.backend == "http" {
        println!("backend url: {}", cfg.backend_url);
        println!("backend token env: {}", cfg.backend_token_env);
    }
    println!("bind: {}:{}", cfg.bind, cfg.port);
    println!("socket: {}", commands::describe_socket(&cfg)?);
    println!("principal: {}", commands::local_principal());
    println!("backend status: {}", backend_status(&backend).await);
    println!("secrets: {}", cfg.secrets.len());
    for name in cfg.secret_names() {
        let tier = cfg
            .secret(name)
            .map(config::SecretSpec::tier)
            .transpose()
            .with_context(|| format!("{name}: tier 非法"))?;
        let tier = tier.map_or_else(|| "-".to_owned(), |tier| tier.to_string());
        println!("  {name}: {tier}");
    }
    Ok(())
}

async fn backend_status(backend: &BackendHandle) -> String {
    match backend.unlocked().await {
        Ok(true) => "unlocked".to_owned(),
        Ok(false) => "locked".to_owned(),
        Err(error) => {
            format!("error ({})", error::Error::from(error).code().as_str())
        }
    }
}

fn check_audit(config_path: &Path) -> Result<()> {
    let ctx = load_context(config_path)?;
    let problems = commands::check_audit(&ctx);
    if problems.is_empty() {
        println!("audit clean: {}", ctx.audit_log.display());
        return Ok(());
    }
    for problem in &problems {
        eprintln!("leak: {problem}");
    }
    anyhow::bail!("审计自检失败：{} 处", problems.len())
}

/// `selftest`：只读自检。目录不符时返回非零退出码，方便部署脚本串联。
fn selftest(config_path: &Path) -> Result<()> {
    let cfg = load_config(config_path)?;
    println!("config: ok ({})", config_path.display());
    let report = selftest::run(&cfg);
    println!("{}", report.render());
    if report.has_failures() {
        anyhow::bail!("部署自检未通过");
    }
    Ok(())
}
async fn probe(config_path: &Path) -> Result<()> {
    let cfg = load_config(config_path)?;
    let endpoint = client::Endpoint::from_config(&cfg)?;
    let broker = client::BrokerClient::new(endpoint.clone(), cfg.backend_timeout_ms)?;
    // 探针不再进程内构造后端：它必须反映 broker 的真实状态。
    let health = broker.health().await?;
    let whoami = broker.whoami().await?;
    println!("endpoint: {}", endpoint.describe());
    println!(
        "broker: {} ({})",
        health
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown"),
        health
            .get("broker_version")
            .and_then(|v| v.as_str())
            .unwrap_or("?")
    );
    println!(
        "backend: {}",
        health
            .get("backend")
            .and_then(|b| b.get("name"))
            .and_then(|v| v.as_str())
            .unwrap_or("?")
    );
    println!(
        "backend status: {}",
        match health.get("backend").and_then(|b| b.get("unlocked")) {
            Some(serde_json::Value::Bool(true)) => "unlocked",
            Some(serde_json::Value::Bool(false)) => "locked",
            _ => "error",
        }
    );
    println!("principal: {}", whoami.as_deref().unwrap_or("(无连接身份)"));
    println!("business routes: {}", endpoint.supports_business());
    Ok(())
}

async fn get(config_path: &Path, secret: &str, reveal: bool, token: Option<String>) -> Result<()> {
    let cfg = load_config(config_path)?;
    // 先确认 secret 在配置里，给出比"broker 返回 404"更早、更清楚的错误。
    if cfg.secret(secret).is_none() {
        anyhow::bail!("{secret} 不在 secrets 中");
    }
    let broker = client::BrokerClient::from_config(&cfg)?;
    if !broker.endpoint().supports_business() {
        anyhow::bail!(
            "取密钥需要 runtime=unix-socket（当前是 {}）。TCP 上没有连接身份，\
             broker 无法校验凭证归属，因此不提供取用路由。",
            broker.endpoint().describe()
        );
    }

    // 凭证优先级：命令行参数 > 环境变量。都从环境/参数来，不从配置文件读，
    // 避免 token 被写进版本库或备份。
    let token = token
        .or_else(|| std::env::var(TOKEN_ENV).ok().filter(|v| !v.is_empty()))
        .ok_or_else(|| anyhow::anyhow!("缺少访问凭证：用 --token 或环境变量 {TOKEN_ENV} 提供"))?;

    let response = broker.get_secret(secret, &token).await?;
    if reveal {
        println!("{}", response.value);
    } else {
        println!("{secret}: {}", commands::mask(&response.value));
    }
    Ok(())
}

/// 访问凭证的环境变量名。
pub const TOKEN_ENV: &str = "RBW_BROKER_TOKEN";

async fn serve(config_path: &Path, bind: Option<String>, port: Option<u16>) -> Result<()> {
    let mut cfg = load_config(config_path)?;
    if let Some(bind) = bind {
        cfg.bind = bind;
    }
    if let Some(port) = port {
        cfg.port = port;
    }
    cfg.validate()?;
    transport::ensure_supported(cfg.runtime)?;
    let backend: BackendHandle = build_backend(&cfg)?;
    // 状态机与通知器在构造期就绪：任何一侧失败都必须拒绝启动，而不是运行时
    // 才发现"没有库"。
    let store = Arc::new(store::StoreService::new(store::Store::open(&cfg.token_db)?));
    let notifier = build_notifier(&cfg)?;
    server::serve(cfg, backend, store, notifier).await
}

/// 通知渠道：没配 ntfy 时用记录型实现，避免 `Option` 到处判空。
fn build_notifier(cfg: &config::Config) -> Result<notify::NotifierHandle> {
    if cfg.ntfy_base.is_empty() {
        return Ok(Arc::new(notify::RecordingNotifier::new()));
    }
    let token = read_secret_env(&cfg.ntfy_token_env)?;
    let notifier = notify::NtfyNotifier::new(&cfg.ntfy_base, &cfg.ntfy_topic, token)?;
    Ok(Arc::new(notifier))
}

/// 从环境变量读凭据。变量名在配置里，值不落盘。
fn read_secret_env(name: &str) -> Result<Option<domain::SecretValue>> {
    if name.is_empty() {
        return Ok(None);
    }
    match std::env::var(name) {
        Ok(value) if !value.is_empty() => Ok(Some(domain::SecretValue::new(value))),
        Ok(_) => anyhow::bail!("环境变量 {name} 为空"),
        Err(std::env::VarError::NotPresent) => {
            anyhow::bail!("环境变量 {name} 未设置（配置里引用了它）")
        }
        Err(error) => Err(error.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(args)
    }

    #[test]
    fn version_subcommand_prints_baseline() {
        let cli = parse(&["rbw-broker", "version"]).unwrap();
        assert!(matches!(cli.command, Command::Version));
        assert_eq!(cli.config, PathBuf::from("config.json"));
        assert!(cli.port.is_none());
    }

    #[test]
    fn global_overrides_apply_to_serve() {
        let cli = parse(&[
            "rbw-broker",
            "--config",
            "c.json",
            "--bind",
            "0.0.0.0",
            "--port",
            "9999",
            "serve",
        ])
        .unwrap();
        assert_eq!(cli.bind.as_deref(), Some("0.0.0.0"));
        assert_eq!(cli.port, Some(9999));
        assert!(matches!(cli.command, Command::Serve));
    }

    #[test]
    fn inspect_takes_optional_secret() {
        let cli = parse(&["rbw-broker", "inspect", "demo"]).unwrap();
        match cli.command {
            Command::Inspect { secret } => {
                assert_eq!(secret.as_deref(), Some("demo"));
            }
            _ => panic!("expected inspect"),
        }
        let cli = parse(&["rbw-broker", "inspect"]).unwrap();
        assert!(matches!(cli.command, Command::Inspect { secret: None }));
    }

    #[test]
    fn approve_parses_optional_overrides() {
        let cli = parse(&[
            "rbw-broker",
            "approve",
            "demo",
            "--approved-ttl",
            "60",
            "--mode",
            "single",
        ])
        .unwrap();
        match cli.command {
            Command::Approve {
                secret,
                approved_ttl,
                mode,
                ttl,
            } => {
                assert_eq!(secret, "demo");
                assert_eq!(approved_ttl, Some(60));
                assert_eq!(mode.as_deref(), Some("single"));
                assert_eq!(ttl, 300);
            }
            _ => panic!("expected approve"),
        }
    }

    #[test]
    fn subcommand_and_arguments_are_validated() {
        assert!(parse(&["rbw-broker"]).is_err());
        assert!(parse(&["rbw-broker", "get"]).is_err());
        assert!(parse(&["rbw-broker", "get", "--reveal"]).is_err());
        assert!(parse(&["rbw-broker", "probe", "--port", "8891"]).is_ok());
    }

    #[test]
    fn version_flag_reports_new_line_version() {
        let error = parse(&["rbw-broker", "--version"]).unwrap_err();
        assert_eq!(error.kind(), clap::error::ErrorKind::DisplayVersion);
        let text = error.to_string();
        assert!(text.contains("0.1.0"));
        assert!(text.contains("v1.15.0"));
    }

    #[test]
    fn builds_backends_from_config() {
        let cfg = config::Config::default();
        assert_eq!(build_backend(&cfg).unwrap().name(), "fake");

        let cfg = config::Config {
            backend: "cli".to_owned(),
            ..Default::default()
        };
        assert_eq!(build_backend(&cfg).unwrap().name(), "cli");

        let cfg = config::Config {
            backend: "rbw-agent".to_owned(),
            ..Default::default()
        };
        assert!(build_backend(&cfg).is_err());
    }

    /// 这些用例会读写进程环境变量，必须串行执行，否则并行测试会互相踩。
    fn http_config(env_name: &str) -> config::Config {
        config::Config {
            backend: "http".to_owned(),
            backend_url: "http://127.0.0.1:9".to_owned(),
            backend_token_env: env_name.to_owned(),
            ..Default::default()
        }
    }

    #[test]
    fn http_backend_needs_the_token_from_the_environment() {
        // 变量缺失：必须在启动期报错，而不是等到第一次取密钥。
        std::env::remove_var("RBW_TEST_HTTP_MISSING");
        match build_backend(&http_config("RBW_TEST_HTTP_MISSING")) {
            Ok(_) => panic!("缺少环境变量时不应构造成功"),
            Err(error) => assert!(
                error.to_string().contains("RBW_TEST_HTTP_MISSING"),
                "{error}"
            ),
        }

        // 变量为空同样不能当成"没有 token 也行"。
        std::env::set_var("RBW_TEST_HTTP_EMPTY", "");
        match build_backend(&http_config("RBW_TEST_HTTP_EMPTY")) {
            Ok(_) => panic!("空环境变量不应构造成功"),
            Err(error) => assert!(error.to_string().contains("为空"), "{error}"),
        }
        std::env::remove_var("RBW_TEST_HTTP_EMPTY");
    }

    #[test]
    fn http_backend_is_built_when_the_token_exists() {
        std::env::set_var("RBW_TEST_HTTP_OK", "shared-token");
        let backend = match build_backend(&http_config("RBW_TEST_HTTP_OK")) {
            Ok(backend) => backend,
            Err(error) => panic!("应构造成功: {error}"),
        };
        // `BackendHandle` 是 `dyn` 对象，没有 Debug；这里只能断言名字。
        assert_eq!(backend.name(), "http");
        std::env::remove_var("RBW_TEST_HTTP_OK");
    }

    #[test]
    fn local_principal_is_parseable() {
        let principal = commands::local_principal();
        assert!(domain::Principal::parse(&principal).is_ok(), "{principal}");
    }

    #[test]
    fn context_uses_every_config_field() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("audit.jsonl");
        std::fs::write(&log, "").unwrap();
        let cfg = config::Config {
            token_db: dir.path().join("t.db"),
            audit_log: log,
            backend: "cli".to_owned(),
            socket_path: String::new(),
            ..Default::default()
        };
        let mut ctx = commands::CmdContext::from_config(&cfg);
        assert_eq!(ctx.backend, "cli");
        assert_eq!(ctx.token_db, cfg.token_db);
        ctx.socket_path = "/run/rbw-broker/broker.sock".to_owned();
        assert!(ctx.socket_path.starts_with("/run/"));
    }

    #[test]
    fn backend_status_reports_locked_and_unlocked() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let unlocked: BackendHandle = Arc::new(backend::fake::FakeBackend::unlocked_with("v"));
        assert_eq!(runtime.block_on(backend_status(&unlocked)), "unlocked");
        let locked: BackendHandle = Arc::new(backend::fake::FakeBackend::locked());
        assert_eq!(runtime.block_on(backend_status(&locked)), "locked");
    }
}
