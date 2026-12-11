//! 审批通知的端到端断言：真的启动 broker、真的连 socket、真的发一条 HTTP。
//!
//! 只在 Unix 上跑：业务路由只挂 Unix socket。
//!
//! 用一台假 ntfy 服务代替真实实例——它记录收到的请求，测试断言"什么时候发、
//! 发了几条、里面有没有不该有的东西"。不引入 mock 依赖。

#![cfg(unix)]

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;

/// 假 ntfy 收到的请求。
#[derive(Debug, Clone, Default)]
struct Captured {
    authorization: Option<String>,
    body: String,
}

struct FakeNtfy {
    addr: std::net::SocketAddr,
    captured: Arc<Mutex<Vec<Captured>>>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
}

async fn spawn_fake_ntfy() -> FakeNtfy {
    use axum::extract::State;
    use axum::http::HeaderMap;
    use axum::routing::post;

    #[derive(Clone)]
    struct Ctx(Arc<Mutex<Vec<Captured>>>);

    async fn publish(
        State(ctx): State<Ctx>,
        headers: HeaderMap,
        body: String,
    ) -> axum::http::StatusCode {
        ctx.0.lock().unwrap().push(Captured {
            authorization: headers
                .get(axum::http::header::AUTHORIZATION)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned),
            body,
        });
        axum::http::StatusCode::OK
    }

    let captured = Arc::new(Mutex::new(Vec::new()));
    let app = axum::Router::new()
        .route("/{topic}", post(publish))
        .with_state(Ctx(captured.clone()));
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = rx.await;
            })
            .await;
    });
    FakeNtfy {
        addr,
        captured,
        stop: Some(tx),
    }
}

struct Broker(Option<Child>);

impl Drop for Broker {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind(("127.0.0.1", 0))
        .expect("bind")
        .local_addr()
        .unwrap()
        .port()
}

fn write_config(dir: &Path, socket: &Path, ntfy: &str, port: u16, admin: &str) -> PathBuf {
    assert!(
        !admin.is_empty(),
        "配置必须写 admin，否则 /issue 一类路径会静默关闭"
    );
    let path = dir.join("config.json");
    let body = format!(
        r#"{{
  "bind": "127.0.0.1",
  "port": {port},
  "runtime": "unix-socket",
  "socket_path": "{}",
  "socket_mode": "0660",
  "backend": "fake",
  "token_db": "{}",
  "audit_log": "{}",
  "ntfy_base": "{ntfy}",
  "ntfy_topic": "rbw-it",
  "admin_principal": "{admin}",
  "secrets": {{
    "demo": {{ "tier": "low", "name": "vault:demo" }},
    "hq": {{ "tier": "high", "name": "vault:hq" }}
  }}
}}
"#,
        socket.display(),
        dir.join("token.db").display(),
        dir.join("audit.jsonl").display(),
    );
    std::fs::write(&path, body).unwrap();
    path
}

fn spawn(config: &Path, port: u16) -> Broker {
    let child = Command::new(env!("CARGO_BIN_EXE_rbw-broker"))
        .arg("--config")
        .arg(config)
        .arg("--port")
        .arg(port.to_string())
        .arg("serve")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn broker");
    Broker(Some(child))
}

fn wait_for<F: FnMut() -> bool>(mut probe: F, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if probe() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    probe()
}

fn request(socket: &Path, raw: &str) -> (u16, String) {
    let mut stream = std::os::unix::net::UnixStream::connect(socket).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(raw.as_bytes()).unwrap();
    stream.flush().unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    let status = response
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    let body = response
        .split_once("\r\n\r\n")
        .map_or("", |(_, body)| body)
        .to_owned();
    (status, body)
}

fn post(socket: &Path, path: &str, body: &str) -> (u16, String) {
    let raw = format!(
        "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    request(socket, &raw)
}

#[tokio::test(flavor = "multi_thread")]
async fn request_sends_exactly_one_notification_without_the_secret() {
    let ntfy = spawn_fake_ntfy().await;
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("broker.sock");
    let port = free_port();
    let config = write_config(
        dir.path(),
        &socket,
        &format!("http://{}", ntfy.addr),
        port,
        "uid:0",
    );
    let _broker = spawn(&config, port);

    assert!(
        wait_for(|| socket.exists(), Duration::from_secs(15)),
        "socket 未出现"
    );

    let body = r#"{"secret":"hq","ttl":120,"reason":"排查"}"#;
    let (status, response) = post(&socket, "/request", body);
    assert_eq!(status, 201, "第一次申请应新建: {response}");
    assert!(response.contains("\"state\":\"pending\""), "{response}");

    // 去重：同一 label 再申请一次，不应再发通知。
    let (status, response) = post(&socket, "/request", body);
    assert_eq!(status, 200, "第二次应命中已有请求: {response}");

    let received = ntfy.captured.lock().unwrap().clone();
    assert_eq!(received.len(), 1, "只应发一条: {received:?}");

    let sent = &received[0];
    // ntfy 的凭据只能走 header；这个用例没配 token，因此不应有 Authorization。
    assert!(sent.authorization.is_none(), "{sent:?}");

    assert!(sent.body.contains("hq"), "{}", sent.body);
    assert!(sent.body.contains("排查"), "{}", sent.body);
    // 通知里绝不能出现任何 token 形态的串。
    assert!(!sent.body.contains("sb_a_"), "{}", sent.body);
    assert!(!sent.body.contains("sb_req_"), "{}", sent.body);
    drop(ntfy.stop);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failing_notifier_does_not_lose_the_request() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("broker.sock");
    let port = free_port();
    // 指向一个没有监听的端口：通知必然失败。
    let config = write_config(dir.path(), &socket, "http://127.0.0.1:1", port, "uid:0");
    let _broker = spawn(&config, port);

    assert!(
        wait_for(|| socket.exists(), Duration::from_secs(15)),
        "socket 未出现"
    );

    let (status, response) = post(&socket, "/request", r#"{"secret":"hq","ttl":60}"#);
    // 通知失败不能让申请消失，也不能让请求变 5xx。
    assert_eq!(status, 201, "{response}");

    // 请求确实落库：轮询状态能查到。
    let value: serde_json::Value = serde_json::from_str(&response).unwrap();
    let id = value["id"].as_str().expect("id").to_owned();
    let raw = format!("GET /request/{id} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    let (status, body) = request(&socket, &raw);
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("\"state\":\"pending\""), "{body}");
}
