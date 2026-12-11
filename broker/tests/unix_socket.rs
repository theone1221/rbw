//! 端到端验证：`bind_with_policy` 的防抢占与权限语义，以及 `/health` 在
//! TCP 与 Unix socket 两条传输上行为一致。
//!
//! 直接启动真实二进制，断言用户可见的行为，而不是内部函数。
//! 仅 Unix 可跑（Windows 上整个文件被跳过）。

#![cfg(unix)]

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn broker_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_rbw-broker"))
}

/// 子进程退出时兜底杀掉，避免测试失败后残留进程占端口。
struct Running(Option<Child>);

impl Drop for Running {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// 以 euid 所属主组作为 `socket_group`：权限 0660 + 同组即可通过。
fn own_group() -> String {
    let gid = unsafe { libc::getegid() };
    let group = unsafe { libc::getgrgid(gid) };
    if group.is_null() {
        return String::new();
    }
    unsafe { std::ffi::CStr::from_ptr((*group).gr_name) }
        .to_string_lossy()
        .into_owned()
}

fn config_json(dir: &Path, socket: &Path, runtime: &str, group: &str, port: u16) -> String {
    let group_field = if group.is_empty() {
        String::new()
    } else {
        format!("  \"socket_group\": \"{group}\",\n")
    };
    format!(
        r#"{{
  "bind": "127.0.0.1",
  "port": {port},
  "runtime": "{runtime}",
  "socket_path": "{}",
  "socket_mode": "0660",
{group_field}  "backend": "fake",
  "token_db": "{}",
  "audit_log": "{}",
  "secrets": {{
    "demo": {{ "tier": "low", "name": "vault:demo" }}
  }}
}}
"#,
        socket.display(),
        dir.join("token.db").display(),
        dir.join("audit.jsonl").display(),
    )
}

fn write_config(dir: &Path, body: &str) -> PathBuf {
    let path = dir.join("config.json");
    std::fs::write(&path, body).unwrap();
    path
}

/// 每个用例用独立端口：`cargo test` 默认并发跑，共享端口会让某个用例
/// 连上别人的 broker，看到的 socket 权限自然对不上。
fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind 临时端口");
    listener.local_addr().expect("读取临时端口").port()
}

fn spawn(config: &Path, port: u16) -> Running {
    let child = Command::new(broker_bin())
        .arg("--config")
        .arg(config)
        .arg("--port")
        .arg(port.to_string())
        .arg("serve")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn rbw-broker serve");
    Running(Some(child))
}

fn run_until_exit(config: &Path, port: u16) -> i32 {
    let mut child = Command::new(broker_bin())
        .arg("--config")
        .arg(config)
        .arg("--port")
        .arg(port.to_string())
        .arg("serve")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    child.wait().unwrap().code().unwrap_or(-1)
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

fn http_get<S>(mut stream: S, target: &str) -> std::io::Result<(u16, String)>
where
    S: std::io::Read + std::io::Write,
{
    write!(
        stream,
        "GET {target} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )?;
    stream.flush()?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw)?;
    let status = raw
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    let body = raw.split_once("\r\n\r\n").map_or("", |(_, body)| body);
    Ok((status, body.to_owned()))
}

fn uds_get(socket: &Path, target: &str) -> std::io::Result<(u16, String)> {
    let stream = std::os::unix::net::UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    http_get(stream, target)
}

fn tcp_get(port: u16, target: &str) -> std::io::Result<(u16, String)> {
    let stream = std::net::TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    http_get(stream, target)
}

fn assert_healthy(body: &str, expected_runtime: &str) {
    let value: serde_json::Value = serde_json::from_str(body).unwrap_or(serde_json::Value::Null);
    assert_eq!(value["status"], "ok", "{body}");
    assert_eq!(value["broker_version"], "0.1.0", "{body}");
    assert_eq!(value["runtime"], expected_runtime, "{body}");
    assert_eq!(value["backend"]["unlocked"], true, "{body}");
}

#[test]
fn stale_socket_is_replaced_and_health_answers_on_both_transports() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("broker.sock");
    let port = free_port();
    // 模拟上一次崩溃后遗留的 socket 文件。
    drop(std::os::unix::net::UnixListener::bind(&socket).unwrap());

    let config = write_config(
        dir.path(),
        &config_json(dir.path(), &socket, "unix-socket", &own_group(), port),
    );
    let running = spawn(&config, port);

    assert!(
        wait_for(|| socket.exists(), Duration::from_secs(15)),
        "socket 未在超时内出现"
    );

    let socket_mode = || std::fs::metadata(&socket).map(|meta| meta.permissions().mode() & 0o777);
    // bind 与 chmod 之间有极短窗口，轮询而不是单点读取。
    let tightened = wait_for(
        || socket_mode().is_ok_and(|mode| mode == 0o660),
        Duration::from_secs(5),
    );
    assert_eq!(
        socket_mode().ok(),
        Some(0o660),
        "socket 权限应在就绪后为 0660"
    );
    assert!(tightened, "socket 权限未在超时内收紧到 0660");

    let (status, body) = uds_get(&socket, "/health").expect("UDS /health");
    assert_eq!(status, 200, "UDS /health 应 200，body={body}");
    assert_healthy(&body, "unix-socket");

    // 业务路由已实现：没有 Bearer 时必须是 401，而不是 404（404 会让人以为路由没挂）。
    let (secret_status, _) = uds_get(&socket, "/secret/demo").expect("UDS /secret");
    assert_eq!(secret_status, 401, "无凭证时 /secret 应 401");

    let (status, body) = uds_get(&socket, "/whoami").expect("UDS /whoami");
    assert_eq!(status, 200, "UDS /whoami 应 200，body={body}");
    let value: serde_json::Value = serde_json::from_str(&body).unwrap_or(serde_json::Value::Null);
    let expected = format!("uid:{}", unsafe { libc::geteuid() });
    assert_eq!(
        value["principal"], expected,
        "socket 连接的 principal 应是对端 uid"
    );

    assert!(
        wait_for(|| tcp_get(port, "/health").is_ok(), Duration::from_secs(10)),
        "TCP 未就绪"
    );
    let (status, body) = tcp_get(port, "/health").expect("TCP /health");
    assert_eq!(status, 200);
    assert_healthy(&body, "unix-socket");

    // TCP 没有连接身份：不能把 UDS 的 principal 泄漏到另一条传输上。
    let (status, body) = tcp_get(port, "/whoami").expect("TCP /whoami");
    assert_eq!(status, 200);
    let value: serde_json::Value = serde_json::from_str(&body).unwrap_or(serde_json::Value::Null);
    assert!(value["principal"].is_null(), "TCP 不应带 principal: {body}");

    // 业务路由只挂 socket：TCP 上必须 404，否则没有 principal 也会被路由到。
    for route in ["/issue", "/request", "/approve", "/deny", "/secret/demo"] {
        let (status, _) = tcp_get(port, route).expect("TCP business route");
        assert_eq!(status, 404, "TCP 不应暴露 {route}");
    }
    let (status, _) = uds_get(&socket, "/secret/demo").expect("UDS /secret");
    assert_eq!(status, 401, "没有 Bearer 时 /secret 应为 401");

    drop(running);
}

#[test]
fn regular_file_at_socket_path_refuses_to_start() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("broker.sock");
    let port = free_port();
    std::fs::write(&socket, b"do not touch").unwrap();
    let config = write_config(
        dir.path(),
        &config_json(dir.path(), &socket, "unix-socket", "", port),
    );

    assert_eq!(run_until_exit(&config, port), 1, "应以非零状态退出");
    assert_eq!(std::fs::read(&socket).unwrap(), b"do not touch");
}

#[test]
fn missing_socket_group_refuses_to_start() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("broker.sock");
    let port = free_port();
    let config = write_config(
        dir.path(),
        &config_json(
            dir.path(),
            &socket,
            "unix-socket",
            "rbw-no-such-group",
            port,
        ),
    );

    assert_eq!(
        run_until_exit(&config, port),
        1,
        "不存在的 socket_group 必须拒绝启动"
    );
    assert!(!socket.exists());
}

#[test]
fn tcp_runtime_rejects_socket_path() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("broker.sock");
    let port = free_port();
    let config = write_config(
        dir.path(),
        &config_json(dir.path(), &socket, "tcp", "", port),
    );

    assert_eq!(
        run_until_exit(&config, port),
        1,
        "runtime=tcp 时设置 socket_path 必须报错"
    );
    assert!(!socket.exists());
}
