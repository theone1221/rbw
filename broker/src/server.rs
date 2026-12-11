#![allow(dead_code)]
//! HTTP 服务。
//!
//! - TCP 路由只挂 `/health`、`/whoami`；
//! - 业务路由（`/issue`、`/request`、`/approve`、`/deny`、`/secret/<name>`）
//!   只在 Unix socket 上挂载，见 [`routes`]。

mod routes;

use crate::backend::BackendHandle;
use crate::baseline;
use crate::config::{Config, RuntimeMode};
use crate::error::ErrorCode;
use crate::notify::Notifier;
use crate::store::StoreService;
use crate::version;
use axum::{extract::State, http::StatusCode, response::IntoResponse, Json, Router};
use serde_json::json;
use std::sync::Arc;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub backend: BackendHandle,
    /// token/request 状态机。构造期打开 DB，失败即拒绝启动。
    pub store: Arc<StoreService>,
    /// 审批通知渠道。未配置时用 `RecordingNotifier`，不会静默跳过。
    pub notifier: Arc<dyn Notifier>,
    audit_log: Arc<std::path::PathBuf>,
}

impl AppState {
    pub fn new(
        config: Arc<Config>,
        backend: BackendHandle,
        store: Arc<StoreService>,
        notifier: Arc<dyn Notifier>,
    ) -> Self {
        let audit_log = Arc::new(config.audit_log.clone());
        Self {
            config,
            backend,
            store,
            notifier,
            audit_log,
        }
    }

    /// 审计写入器。每次新建一个句柄即可：`AuditSink` 只持有路径与锁，
    /// 追加写由文件系统保证顺序。
    pub fn audit(&self) -> crate::audit::AuditSink {
        crate::audit::AuditSink::new((*self.audit_log).clone())
    }
}

/// 只挂 `/health` 与 `/whoami` 的 router。TCP 永远用这个。
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/health", axum::routing::get(health))
        .route("/whoami", axum::routing::get(whoami))
        .with_state(Arc::new(state))
}

/// 业务 router：只在 Unix socket 上挂载。
///
/// 与 [`router`] 分开是安全约束，不是整理：只要业务路由被挂到 TCP，
/// 连接就没有 principal，"token.principal == 连接 principal" 这条不变量会退化成
/// "TCP 上不校验"。两条 router 各自独立，谁也不会顺带获得另一条的路由。
pub fn socket_router(state: AppState) -> Router {
    // 合并而不是替换：`/health` 在两条传输上必须等价，否则运维排查会看到
    // "socket 上健康检查 404"这种假故障。
    router(state.clone()).merge(routes::router(state))
}

/// 调试用：回显连接 principal。TCP 上没有身份，返回 `null`。
async fn whoami(parts: axum::http::request::Parts) -> impl IntoResponse {
    let principal = crate::peer::principal_of(&parts).map(ToString::to_string);
    (StatusCode::OK, Json(json!({ "principal": principal })))
}

/// 把 `ConnectInfo<PrincipalExt>` 搬到请求扩展里，供 handler 直接读。
///
/// `into_make_service_with_connect_info` 只保证**提取器**能拿到 `ConnectInfo`，
/// 不会写进 `parts.extensions`；而拒绝逻辑需要在不依赖具体提取器的位置判断
/// "这个请求有没有连接身份"，所以这里显式搬一次。
#[cfg(unix)]
fn attach_peer_principal(
    axum::extract::ConnectInfo(principal): axum::extract::ConnectInfo<crate::peer::PrincipalExt>,
    mut request: axum::extract::Request,
    next: axum::middleware::Next,
) -> impl std::future::Future<Output = axum::response::Response> {
    request.extensions_mut().insert(principal);
    next.run(request)
}

async fn health(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let unlocked = state.backend.unlocked().await;
    let (status, backend) = match unlocked {
        Ok(true) => (
            StatusCode::OK,
            json!({"name": state.backend.name(), "unlocked": true}),
        ),
        Ok(false) => (
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"name": state.backend.name(), "unlocked": false}),
        ),
        Err(error) => (
            StatusCode::SERVICE_UNAVAILABLE,
            json!({
                "name": state.backend.name(),
                "error": crate::error::Error::from(error).code().as_str(),
            }),
        ),
    };
    (
        status,
        Json(json!({
            "status": if status == StatusCode::OK { "ok" } else { "degraded" },
            "broker_version": version::display_version(),
            "baseline": {
                "rbw": version::reference_line(),
                "reference_commit": baseline::REFERENCE_COMMIT,
                "branch": version::baseline_line(),
            },
            "runtime": match state.config.runtime {
                RuntimeMode::Tcp => "tcp",
                RuntimeMode::UnixSocket => "unix-socket",
            },
            "backend": backend,
        })),
    )
}

pub async fn serve(
    config: Config,
    backend: BackendHandle,
    store: Arc<StoreService>,
    notifier: Arc<dyn Notifier>,
) -> anyhow::Result<()> {
    crate::transport::ensure_supported(config.runtime)?;
    let runtime = config.runtime;
    let state = Arc::new(AppState::new(Arc::new(config), backend, store, notifier));
    let tcp = tcp_listener(&state.config).await?;
    match runtime {
        RuntimeMode::Tcp => serve_tcp(tcp, state).await,
        #[cfg(unix)]
        RuntimeMode::UnixSocket => unix::serve(state, tcp).await,
        #[cfg(not(unix))]
        RuntimeMode::UnixSocket => anyhow::bail!("runtime=unix-socket 仅在 Unix 平台可用"),
    }
}

/// 错误码 → HTTP 状态；业务路由（M3 S3–S6）会直接复用。
pub fn status_for(code: ErrorCode) -> StatusCode {
    StatusCode::from_u16(code.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
}

async fn tcp_listener(config: &Config) -> anyhow::Result<tokio::net::TcpListener> {
    let listener = tokio::net::TcpListener::bind((config.bind.as_str(), config.port)).await?;
    log::info!("rbw-broker listening on {}:{}", config.bind, config.port);
    Ok(listener)
}

async fn serve_tcp(listener: tokio::net::TcpListener, state: Arc<AppState>) -> anyhow::Result<()> {
    axum::serve(listener, router((*state).clone()))
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

/// 启用 socket 时 TCP 只保留 `/health`，业务路由并入 socket listener。
pub async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}

#[cfg(unix)]
mod unix {
    use super::{shutdown_signal, AppState};
    use crate::transport::unix as uds;
    use anyhow::Result;
    use std::sync::Arc;

    /// TCP 与 socket 共用同一个 router：`/health` 在两条传输上行为一致。
    ///
    /// 区别只在身份：UDS 的 listener 在 accept 时快照 `SO_PEERCRED`，并通过
    /// `ConnectInfo<PrincipalExt>` 注入到每个请求的扩展里（见 `peer` 模块注释）。
    /// TCP 不注入任何身份，`/whoami` 因此返回 `null`。
    pub async fn serve(state: Arc<AppState>, tcp: tokio::net::TcpListener) -> Result<()> {
        let path = state.config.socket_path.clone();
        let listener = uds::bind_with_policy(
            std::path::Path::new(&path),
            &state.config.socket_mode,
            &state.config.socket_group,
        )?;
        log::info!("rbw-broker listening on unix socket {path}");

        let tcp_task = axum::serve(tcp, super::router((*state).clone()))
            .with_graceful_shutdown(shutdown_signal());
        let socket_router = super::socket_router((*state).clone())
            .layer(axum::middleware::from_fn(super::attach_peer_principal));
        let socket_task = axum::serve(
            uds::PeerUdsListener::new(listener),
            socket_router.into_make_service_with_connect_info::<crate::peer::PrincipalExt>(),
        )
        .with_graceful_shutdown(shutdown_signal());

        tokio::try_join!(tcp_task, socket_task)?;
        Ok(())
    }
}

#[cfg(test)]
pub mod test_support {
    use super::*;
    use crate::backend::fake::FakeBackend;
    use crate::config::SecretSpec;
    use crate::notify::RecordingNotifier;

    /// 测试用的最小 `AppState`：内存库 + 假后端 + 记录型通知器。
    ///
    /// # Panics
    ///
    /// 内存库无法打开时 panic；只在测试里使用，构造失败属于环境问题。
    pub fn state() -> AppState {
        state_with_admin("")
    }

    /// 同上，`admin_principal` 可定制。
    ///
    /// # Panics
    ///
    /// 同 [`state`]。
    pub fn state_with_admin(admin: &str) -> AppState {
        let mut config = Config {
            admin_principal: admin.to_owned(),
            ..Default::default()
        };
        config.secrets.insert(
            "demo".to_owned(),
            SecretSpec {
                tier: "low".to_owned(),
                name: Some("vault:demo".to_owned()),
                ..Default::default()
            },
        );
        config.secrets.insert(
            "hq".to_owned(),
            SecretSpec {
                tier: "high".to_owned(),
                name: Some("vault:hq".to_owned()),
                ..Default::default()
            },
        );
        AppState::new(
            Arc::new(config),
            Arc::new(FakeBackend::unlocked_with("fake-value")),
            Arc::new(StoreService::new(
                crate::store::Store::open_in_memory().expect("内存库"),
            )),
            Arc::new(RecordingNotifier::new()),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::fake::FakeBackend;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    async fn get(path: &str, backend: BackendHandle) -> (StatusCode, serde_json::Value) {
        let base = test_support::state();
        let app = router(AppState { backend, ..base });
        let response = app
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let value = serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
        (status, value)
    }

    #[tokio::test]
    async fn health_reports_version_and_backend() {
        let (status, body) = get("/health", Arc::new(FakeBackend::unlocked_with("v"))).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["status"], "ok");
        assert_eq!(body["runtime"], "tcp");
        assert_eq!(body["backend"]["name"], "fake");
        assert_eq!(body["backend"]["unlocked"], true);
        assert!(body["baseline"]["rbw"]
            .as_str()
            .unwrap()
            .ends_with("v1.15.0"));
    }

    #[tokio::test]
    async fn locked_backend_degrades_health() {
        let (status, body) = get("/health", Arc::new(FakeBackend::locked())).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["status"], "degraded");
        assert_eq!(body["backend"]["unlocked"], false);
    }

    #[tokio::test]
    async fn unknown_routes_are_404() {
        let (status, _) = get("/nope", Arc::new(FakeBackend::locked())).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn whoami_reports_no_principal_on_tcp() {
        // TCP 上没有连接身份：/whoami 必须显式返回 null，而不是猜一个。
        let (status, body) = get("/whoami", Arc::new(FakeBackend::unlocked_with("v"))).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body["principal"].is_null(), "{body}");
    }

    #[tokio::test]
    async fn whoami_reports_the_injected_principal() {
        let app = router(AppState {
            backend: Arc::new(FakeBackend::unlocked_with("v")),
            ..test_support::state()
        });
        let principal = crate::domain::Principal::parse("uid:1001").unwrap();
        let request = Request::builder()
            .uri("/whoami")
            .extension(crate::peer::PrincipalExt(Some(principal)))
            .body(Body::empty())
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["principal"], "uid:1001");
    }

    #[test]
    fn status_mapping_matches_error_codes() {
        assert_eq!(
            status_for(ErrorCode::Unauthorized),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            status_for(ErrorCode::Locked),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(status_for(ErrorCode::Timeout), StatusCode::GATEWAY_TIMEOUT);
        assert_eq!(
            status_for(ErrorCode::Internal),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }
}
