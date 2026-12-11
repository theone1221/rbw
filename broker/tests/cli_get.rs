//! CLI 经 broker 取密钥的端到端断言（仅 Unix）。
//!
//! 这一层此前完全没有覆盖：`get` 曾经在进程内直接构造后端，等于让 CLI 成为
//! "另一个密钥权威"，绕过审计与 principal 校验。本文件锁住"走 HTTP"的行为。

#![cfg(unix)]

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn wait_until<F: FnMut() -> bool>(mut probe: F, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if probe() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    probe()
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

fn write_config(dir: &Path, socket: &Path, port: u16) -> PathBuf {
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
  "admin_principal": "uid:0",
  "secrets": {{
    "demo": {{ "tier": "low", "name": "vault:demo" }}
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

fn wait_ready(socket: &Path, timeout: Duration) -> bool {
    wait_until(
        || std::os::unix::net::UnixStream::connect(socket).is_ok(),
        timeout,
    )
}

/// 发一次原始 HTTP 请求，返回 (状态码, body)。
fn post(socket: &Path, path: &str, body: &str) -> (u16, String) {
    let mut stream = std::os::unix::net::UnixStream::connect(socket).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let raw = format!(
        "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(raw.as_bytes()).unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    let status = response
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    let body = response
        .split_once("\r\n\r\n")
        .map_or(String::new(), |(_, rest)| rest.to_owned());
    (status, body)
}

fn cli(config: &Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_rbw-broker"))
        .arg("--config")
        .arg(config)
        .args(args)
        .output()
        .expect("run cli")
}

#[test]
fn get_goes_through_the_broker_and_needs_a_token() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("broker.sock");
    let port = free_port();
    let config = write_config(dir.path(), &socket, port);
    let broker = spawn(&config, port);
    assert!(
        wait_ready(&socket, Duration::from_secs(15)),
        "socket 未就绪"
    );

    // 1. 没有凭证：必须在本地就被拒绝，并且不打印任何密钥内容。
    let output = cli(&config, &["get", "demo"]);
    assert!(!output.status.success(), "无凭证时应失败");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("RBW_BROKER_TOKEN"), "{stderr}");

    // 2. 非法凭证：broker 401，CLI 传递错误码。
    let output = cli(&config, &["get", "demo", "--token", "sb_a_deadbeef"]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("unauthorized"), "{stderr}");

    // 3. 正常流程：管理员签发一张 low 档凭证，然后取用。
    let (status, body) = post(
        &socket,
        "/issue",
        r#"{"secret":"demo","principal":"uid:1001","ttl":60}"#,
    );
    assert_eq!(status, 403, "admin 是 uid:0，测试进程不是 root: {body}");

    // 测试进程不是 root，因此改用"把 admin 设成自己"的配置重新启动一次。
    drop(broker);
    let uid = unsafe { libc::geteuid() };
    let admin = format!("uid:{uid}");
    let config = write_config(dir.path(), &socket, port);
    let raw = std::fs::read_to_string(&config)
        .unwrap()
        .replace("\"uid:0\"", &format!("\"{admin}\""));
    std::fs::write(&config, raw).unwrap();
    let _broker = spawn(&config, port);
    assert!(
        wait_ready(&socket, Duration::from_secs(15)),
        "socket 未就绪"
    );

    let (status, body) = post(
        &socket,
        "/issue",
        &format!(r#"{{"secret":"demo","principal":"{admin}","ttl":60}}"#),
    );
    assert_eq!(status, 201, "签发应成功: {body}");
    let value: serde_json::Value = serde_json::from_str(&body).unwrap();
    let token = value["token"].as_str().expect("token").to_owned();

    let output = cli(&config, &["get", "demo", "--token", &token, "--reveal"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("fake-value"),
        "应拿到 fake 后端的值: {stdout}"
    );

    // 4. 默认不 reveal：只打印掩码，且不打印原值。
    //    注意 low 档默认是 single：上一次 reveal 已经用掉唯一一次，这里换一张新凭证。
    let (status, body) = post(
        &socket,
        "/issue",
        &format!(r#"{{"secret":"demo","principal":"{admin}","ttl":60}}"#),
    );
    assert_eq!(status, 201, "第二次签发应成功: {body}");
    let value: serde_json::Value = serde_json::from_str(&body).unwrap();
    let second = value["token"].as_str().expect("token").to_owned();

    let output = cli(&config, &["get", "demo", "--token", &second]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!stdout.contains("fake-value"), "默认应掩码: {stdout}");
    assert!(stdout.contains("***"), "{stdout}");

    // 5. single 凭证只能用一次：第三次必须被拒绝。
    let output = cli(&config, &["get", "demo", "--token", &second]);
    assert!(!output.status.success(), "single 凭证不应能复用");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("unauthorized"), "{stderr}");
}

#[test]
fn get_refuses_on_tcp_because_there_is_no_connection_identity() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    std::fs::write(
        &config,
        r#"{"bind":"127.0.0.1","port":18896,"runtime":"tcp","backend":"fake",
            "token_db":"t.db","audit_log":"a.log",
            "secrets":{"demo":{"tier":"low","name":"vault:demo"}}}"#,
    )
    .unwrap();

    let output = cli(&config, &["get", "demo", "--token", "sb_a_x"]);
    assert!(!output.status.success(), "TCP 上取密钥必须失败");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("unix-socket"), "{stderr}");
}
