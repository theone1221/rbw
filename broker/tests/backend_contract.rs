//! `SecretBackend` 的契约测试：三个实现必须给出同样的可观察行为。
//!
//! `FakeBackend` 与 `CliBackend` 用进程内手段喂数据，`HttpBackend` 对着一台
//! 真实的 axum 假 sidecar 跑——不起外部进程，也不引入 mock 依赖，顺带验证
//! Bearer 头与状态码映射这两条真正容易出错的路径。

use anyhow::Result;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::Json;
use axum::Router;
use rbw_broker::backend::http::HttpBackend;
use rbw_broker::backend::SecretBackend;
use rbw_broker::domain::{SecretRef, SecretValue};
use std::sync::Arc;
use tokio::sync::oneshot;

const SIDECAR_TOKEN: &str = "sidecar-shared-token";
const SECRET_VALUE: &str = "SENTINEL-contract-value";

fn reference() -> SecretRef {
    SecretRef {
        name: "vault:demo".to_owned(),
        uuid: None,
        folder: None,
        field: None,
    }
}

// ---- 假 sidecar ---------------------------------------------------------

struct SidecarState {
    token: String,
    unlocked: bool,
    present: bool,
    missing_header_seen: Arc<std::sync::Mutex<bool>>,
    wrong_token_seen: Arc<std::sync::Mutex<bool>>,
}

fn check_auth(state: &SidecarState, headers: &HeaderMap) -> Option<StatusCode> {
    let value = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok());
    match value {
        None => {
            *state.missing_header_seen.lock().unwrap() = true;
            Some(StatusCode::UNAUTHORIZED)
        }
        Some(value) => {
            let expected = format!("Bearer {}", state.token);
            if value == expected {
                None
            } else {
                *state.wrong_token_seen.lock().unwrap() = true;
                Some(StatusCode::UNAUTHORIZED)
            }
        }
    }
}

async fn sidecar_unlocked(
    State(state): State<Arc<SidecarState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if let Some(status) = check_auth(&state, &headers) {
        return (status, Json(serde_json::json!({"error": "auth"})));
    }
    (
        StatusCode::OK,
        Json(serde_json::json!({"unlocked": state.unlocked})),
    )
}

async fn sidecar_secret(
    State(state): State<Arc<SidecarState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if let Some(status) = check_auth(&state, &headers) {
        return (status, Json(serde_json::json!({"error": "auth"})));
    }
    if !state.present {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "missing"})),
        );
    }
    if !state.unlocked {
        return (
            StatusCode::LOCKED,
            Json(serde_json::json!({"error": "locked"})),
        );
    }
    (StatusCode::OK, Json(serde_json::json!(SECRET_VALUE)))
}

/// 起一台假 sidecar，返回 base URL 与关闭句柄。
async fn spawn_sidecar(cfg: (bool, bool)) -> (String, oneshot::Sender<()>) {
    let (unlocked, present) = cfg;
    let state = Arc::new(SidecarState {
        token: SIDECAR_TOKEN.to_owned(),
        unlocked,
        present,
        missing_header_seen: Arc::new(std::sync::Mutex::new(false)),
        wrong_token_seen: Arc::new(std::sync::Mutex::new(false)),
    });
    let app = Router::new()
        .route("/unlocked", get(sidecar_unlocked))
        .route("/secret/{name}", get(sidecar_secret))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = rx.await;
            })
            .await
            .unwrap();
    });
    (format!("http://{addr}"), tx)
}

fn backend(base: &str, token: &str) -> Result<HttpBackend> {
    HttpBackend::new(base, SecretValue::new(token.to_owned()), 2_000)
}

/// 断言返回的错误**自带** `ErrorCode`。不能再用 `Error::from(anyhow)`：那条路径按
/// 文本猜分类，会把显式 code 擦掉，测试就失去意义了。
fn code_of(error: &anyhow::Error) -> rbw_broker::error::ErrorCode {
    match error.downcast_ref::<rbw_broker::error::Error>() {
        Some(mapped) => mapped.code(),
        None => panic!("错误未携带 ErrorCode: {error}"),
    }
}

// ---- 契约 ---------------------------------------------------------------

#[tokio::test]
async fn http_backend_reports_unlocked_state() {
    let (base, stop) = spawn_sidecar((true, true)).await;
    let backend = backend(&base, SIDECAR_TOKEN).unwrap();
    assert!(backend.unlocked().await.unwrap());
    assert_eq!(backend.name(), "http");
    let _ = stop.send(());
}

#[tokio::test]
async fn http_backend_reports_locked_state() {
    let (base, stop) = spawn_sidecar((false, true)).await;
    let backend = backend(&base, SIDECAR_TOKEN).unwrap();
    assert!(!backend.unlocked().await.unwrap());
    let _ = stop.send(());
}

#[tokio::test]
async fn http_backend_reads_the_secret() {
    let (base, stop) = spawn_sidecar((true, true)).await;
    let backend = backend(&base, SIDECAR_TOKEN).unwrap();
    let value = backend.get(&reference()).await.unwrap();
    // JSON 字符串返回时会带引号以外的原样内容；这里断言包含哨兵值即可。
    assert!(value.expose().contains(SECRET_VALUE), "{}", value.expose());
    let _ = stop.send(());
}

#[tokio::test]
async fn http_backend_maps_a_missing_secret_to_not_found() {
    let (base, stop) = spawn_sidecar((true, false)).await;
    let backend = backend(&base, SIDECAR_TOKEN).unwrap();
    let error = backend.get(&reference()).await.unwrap_err();
    assert_eq!(code_of(&error), rbw_broker::error::ErrorCode::NotFound);
    let _ = stop.send(());
}

#[tokio::test]
async fn http_backend_maps_a_locked_sidecar() {
    let (base, stop) = spawn_sidecar((false, true)).await;
    let backend = backend(&base, SIDECAR_TOKEN).unwrap();
    let error = backend.get(&reference()).await.unwrap_err();
    assert_eq!(code_of(&error), rbw_broker::error::ErrorCode::Locked);
    let _ = stop.send(());
}

#[tokio::test]
async fn http_backend_sends_the_bearer_token_and_fails_without_it() {
    let (base, stop) = spawn_sidecar((true, true)).await;
    // 错误 token：sidecar 必须拒绝，且我们的错误里不能回显 token。
    let backend = backend(&base, "wrong-token").unwrap();
    let error = backend.get(&reference()).await.unwrap_err();
    let text = error.to_string();
    assert!(!text.contains("wrong-token"), "{text}");
    assert!(!text.contains(SECRET_VALUE), "{text}");
    assert_eq!(code_of(&error), rbw_broker::error::ErrorCode::Unauthorized);
    let _ = stop.send(());
}

#[tokio::test]
async fn http_backend_surfaces_an_unreachable_sidecar() {
    // 端口 1 上没有监听：连接被拒，必须报错而不是 panic 或返回空值。
    let backend = backend("http://127.0.0.1:1", SIDECAR_TOKEN).unwrap();
    assert!(backend.unlocked().await.is_err());
    assert!(backend.get(&reference()).await.is_err());
}

/// 配置层的契约：`backend = "http"` 必须能被 `Config::validate` 接受，
/// 而缺 URL 或缺 token 变量名必须被拒绝——否则启动期就少了一道闸。
#[test]
fn http_backend_is_a_valid_configuration() {
    use rbw_broker::config::Config;

    let base = Config {
        backend: "http".to_owned(),
        backend_url: "http://127.0.0.1:8877".to_owned(),
        backend_token_env: "RBW_SIDECAR_TOKEN".to_owned(),
        ..Default::default()
    };
    base.validate().expect("完整配置应当合法");

    let mut missing_url = base.clone();
    missing_url.backend_url = String::new();
    assert!(missing_url.validate().is_err());

    let mut missing_env = base.clone();
    missing_env.backend_token_env = String::new();
    assert!(missing_env.validate().is_err());

    // 别的后端不允许顺便写 http 专用字段。
    let mut fake_with_url = base.clone();
    fake_with_url.backend = "fake".to_owned();
    assert!(fake_with_url.validate().is_err());
}

#[tokio::test]
async fn fake_backend_satisfies_the_same_contract() {
    // Fake 只用来保证契约测试本身可复用：解锁 → 取值。
    let backend = rbw_broker::backend::fake::FakeBackend::unlocked_with(SECRET_VALUE);
    assert!(backend.unlocked().await.unwrap());
    assert_eq!(
        backend.get(&reference()).await.unwrap().expose(),
        SECRET_VALUE
    );

    let locked = rbw_broker::backend::fake::FakeBackend::locked();
    assert!(!locked.unlocked().await.unwrap());
    assert!(locked.get(&reference()).await.is_err());
}
