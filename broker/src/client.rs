#![allow(dead_code)]
//! CLI 侧的 broker 客户端。
//!
//! 目的：让 CLI **不再进程内构造后端**。此前 `get` / `probe` 直接调
//! `build_backend`，等于 CLI 自己成了"另一个密钥权威"——绕过了 broker 的
//! 审计、状态机与 principal 校验。这里把调用收回到 HTTP。
//!
//! 传输选择与 broker 配置一致：
//! - `runtime = tcp`：`http://127.0.0.1:<port>`，只有 `/health` 与 `/whoami`，
//!   因此**取密钥必须用 socket**；
//! - `runtime = unix-socket`：`http://localhost`，请求经 socket 发出。
//!
//! 这条约束是有意的（见设计 §9.1）：TCP 上没有连接身份，
//! "凭证 principal == 连接 principal" 无从校验。

use crate::config::{Config, RuntimeMode};
use anyhow::{bail, Context, Result};
use serde::de::DeserializeOwned;
use std::path::{Path, PathBuf};

/// 一次 broker 调用的目标。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Endpoint {
    /// `127.0.0.1:<port>`，只有 `/health` 与 `/whoami`。
    Tcp { bind: String, port: u16 },
    /// Unix socket 上的 HTTP；路径是 socket 文件。
    Unix { socket: PathBuf },
}

impl Endpoint {
    /// 从配置推导 endpoint；`runtime = tcp` 时取 bind/port。
    pub fn from_config(config: &Config) -> Result<Self> {
        match config.runtime {
            RuntimeMode::Tcp => Ok(Self::Tcp {
                bind: config.bind.clone(),
                port: config.port,
            }),
            RuntimeMode::UnixSocket => {
                if config.socket_path.is_empty() {
                    bail!("runtime=unix-socket 但 socket_path 为空");
                }
                Ok(Self::Unix {
                    socket: PathBuf::from(&config.socket_path),
                })
            }
        }
    }

    /// 业务路由是否可达。TCP 上没有连接身份，因此不可达。
    pub fn supports_business(&self) -> bool {
        matches!(self, Self::Unix { .. })
    }

    pub fn socket(&self) -> Option<&Path> {
        match self {
            Self::Unix { socket } => Some(socket.as_path()),
            Self::Tcp { .. } => None,
        }
    }

    /// 给人看的一行描述，`doctor` / 报错都用它。
    pub fn describe(&self) -> String {
        match self {
            Self::Tcp { bind, port } => format!("http://{bind}:{port}（仅 /health、/whoami）"),
            Self::Unix { socket } => format!("unix:{}", socket.display()),
        }
    }
}

/// 把 endpoint 构造成一次调用的传输层。
///
/// - TCP 走 `reqwest`（简单、够用）；
/// - UDS 走 `hyper` + `hyper-util`：`reqwest` 不支持 unix socket，而给一个只在
///   本机用的客户端引入额外 feature 不划算。
///
/// 两条路径都**不读环境代理**：broker 在本机，走代理只会把请求送出本机。
fn build_client(endpoint: &Endpoint, timeout_ms: u64) -> Result<Transport> {
    let timeout = std::time::Duration::from_millis(timeout_ms.max(1));
    match endpoint {
        Endpoint::Tcp { bind, port } => {
            let host = if bind == "0.0.0.0" || bind == "::" {
                "127.0.0.1"
            } else {
                bind.as_str()
            };
            let base = format!("http://{host}:{port}");
            let client = reqwest::Client::builder()
                .no_proxy()
                .timeout(timeout)
                .build()
                .context("构建 broker 客户端失败")?;
            Ok(Transport::Tcp { client, base })
        }
        Endpoint::Unix { socket } => {
            // 要求 socket 存在：否则错误会含糊成"连接失败"。
            if !socket.exists() {
                bail!(
                    "broker socket 不存在：{}（broker 未启动？）",
                    socket.display()
                );
            }
            Ok(Transport::Unix {
                socket: socket.clone(),
                timeout,
            })
        }
    }
}

enum Transport {
    Tcp {
        client: reqwest::Client,
        base: String,
    },
    Unix {
        socket: PathBuf,
        timeout: std::time::Duration,
    },
}

/// 一次 HTTP 响应：状态码 + 文本体。
struct RawResponse {
    status: u16,
    body: String,
}

impl Transport {
    async fn get(&self, path: &str, token: Option<&str>) -> Result<RawResponse> {
        match self {
            Self::Tcp { client, base } => {
                let mut request = client.get(format!("{base}{path}"));
                if let Some(token) = token {
                    request = request.bearer_auth(token);
                }
                let response = request.send().await.context("请求 broker 失败")?;
                let status = response.status().as_u16();
                let body = response.text().await.context("读取 broker 响应失败")?;
                Ok(RawResponse { status, body })
            }
            Self::Unix { socket, timeout } => unix_get(socket, path, token, *timeout).await,
        }
    }
}

/// 在 unix socket 上发一次 `GET`。
///
/// `hyper` 1.x 没有现成的 UDS connector，这里用 `TokioIo` 包一个已连接的
/// `UnixStream`，手写一次 `client::conn::http1::handshake`，比引入额外依赖更透明。
#[cfg(unix)]
async fn unix_get(
    socket: &Path,
    path: &str,
    token: Option<&str>,
    timeout: std::time::Duration,
) -> Result<RawResponse> {
    use http_body_util::BodyExt as _;
    use hyper_util::rt::TokioIo;

    let stream = tokio::time::timeout(timeout, tokio::net::UnixStream::connect(socket))
        .await
        .with_context(|| format!("连接 broker socket 超时：{}", socket.display()))?
        .with_context(|| format!("连接 broker socket 失败：{}", socket.display()))?;

    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .context("与 broker 握手失败")?;
    // 连接任务必须持续被 poll，否则响应永远读不到。
    let driver = tokio::spawn(connection);

    let mut builder = hyper::Request::builder()
        .method(hyper::Method::GET)
        .uri(path)
        .header(hyper::header::HOST, "localhost");
    if let Some(token) = token {
        builder = builder.header(hyper::header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let request = builder
        .body(http_body_util::Empty::<bytes::Bytes>::new())
        .context("构造请求失败")?;

    let result = tokio::time::timeout(timeout, async {
        let response = sender.send_request(request).await.context("发送请求失败")?;
        let status = response.status().as_u16();
        let body = response
            .into_body()
            .collect()
            .await
            .context("读取响应失败")?
            .to_bytes();
        Ok::<RawResponse, anyhow::Error>(RawResponse {
            status,
            body: String::from_utf8_lossy(&body).into_owned(),
        })
    })
    .await;

    driver.abort();

    result.with_context(|| format!("等待 broker 响应超时：{}", socket.display()))?
}

#[cfg(not(unix))]
#[allow(clippy::unused_async)]
// 与 unix 版本共用同一个签名；非 Unix 上必然失败，没有 await。
async fn unix_get(
    _socket: &Path,
    _path: &str,
    _token: Option<&str>,
    _timeout: std::time::Duration,
) -> Result<RawResponse> {
    bail!("unix socket 客户端仅在 Unix 平台可用")
}

/// Debug 手写：Transport 持有 reqwest 客户端，不需要把内部状态打出来。
pub struct BrokerClient {
    transport: std::sync::Arc<Transport>,
    endpoint: Endpoint,
}

impl std::fmt::Debug for BrokerClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrokerClient")
            .field("endpoint", &self.endpoint)
            .finish_non_exhaustive()
    }
}

impl BrokerClient {
    pub fn new(endpoint: Endpoint, timeout_ms: u64) -> Result<Self> {
        let transport = build_client(&endpoint, timeout_ms)?;
        Ok(Self {
            transport: std::sync::Arc::new(transport),
            endpoint,
        })
    }

    pub fn from_config(config: &Config) -> Result<Self> {
        Self::new(Endpoint::from_config(config)?, config.backend_timeout_ms)
    }

    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    async fn get_json<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        let response = self.transport.get(path, None).await?;
        if !(200..300).contains(&response.status) {
            bail!(
                "broker 返回 {}{}",
                error_code(&response.body),
                http_hint(response.status)
            );
        }
        serde_json::from_str(&response.body).context("解析 broker 响应失败")
    }

    /// `/health`：任何 endpoint 都可以调用。
    pub async fn health(&self) -> Result<serde_json::Value> {
        self.get_json("/health").await
    }

    /// `/whoami`：回显 broker 看到的连接 principal。
    pub async fn whoami(&self) -> Result<Option<String>> {
        let value: serde_json::Value = self.get_json("/whoami").await?;
        Ok(value
            .get("principal")
            .and_then(|v| v.as_str())
            .map(str::to_owned))
    }

    /// `GET /secret/<name>`，带 Bearer 凭证。只有 socket 可达。
    pub async fn get_secret(&self, name: &str, token: &str) -> Result<SecretResponse> {
        if !self.endpoint.supports_business() {
            bail!(
                "取密钥需要 unix-socket（当前是 {}）；TCP 上没有连接身份，无法校验凭证归属",
                self.endpoint.describe()
            );
        }
        let response = self
            .transport
            .get(&format!("/secret/{name}"), Some(token))
            .await?;
        if !(200..300).contains(&response.status) {
            bail!(
                "broker 拒绝取用：{}{}",
                error_code(&response.body),
                http_hint(response.status)
            );
        }
        serde_json::from_str(&response.body).context("解析 broker 响应失败")
    }
}

/// 从错误体里取 `code`；取不到就用 HTTP 状态，不回显其余内容。
fn error_code(body: &str) -> String {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|value| {
            value
                .get("code")
                .and_then(|code| code.as_str())
                .map(str::to_owned)
        })
        .unwrap_or_else(|| "unknown".to_owned())
}

fn http_hint(status: u16) -> String {
    format!("（HTTP {status}）")
}

#[derive(Clone, serde::Deserialize)]
pub struct SecretResponse {
    pub secret: String,
    pub value: String,
}

impl std::fmt::Debug for SecretResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // 值永远不打印，避免它出现在日志或 panic 信息里。
        f.debug_struct("SecretResponse")
            .field("secret", &self.secret)
            .field("value", &"<redacted>")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tcp_config() -> Config {
        Config {
            runtime: RuntimeMode::Tcp,
            port: 8891,
            ..Default::default()
        }
    }

    #[test]
    fn tcp_endpoint_has_no_business_routes() {
        let endpoint = Endpoint::from_config(&tcp_config()).unwrap();
        assert!(!endpoint.supports_business());
        assert!(endpoint.socket().is_none());
        assert!(endpoint.describe().contains("8891"));
    }

    #[test]
    fn unix_endpoint_supports_business_routes() {
        let config = Config {
            runtime: RuntimeMode::UnixSocket,
            socket_path: "/run/rbw-broker/broker.sock".to_owned(),
            ..Default::default()
        };
        let endpoint = Endpoint::from_config(&config).unwrap();
        assert!(endpoint.supports_business());
        assert_eq!(
            endpoint.socket().unwrap(),
            Path::new("/run/rbw-broker/broker.sock")
        );
    }

    #[test]
    fn unix_endpoint_requires_a_socket_path() {
        let config = Config {
            runtime: RuntimeMode::UnixSocket,
            socket_path: String::new(),
            ..Default::default()
        };
        assert!(Endpoint::from_config(&config).is_err());
    }

    #[test]
    fn wildcard_bind_is_normalised_to_loopback() {
        let config = Config {
            bind: "0.0.0.0".to_owned(),
            ..tcp_config()
        };
        // 通配地址必须归一成 loopback，否则 CLI 会去连 0.0.0.0。
        let endpoint = Endpoint::from_config(&config).unwrap();
        assert_eq!(
            endpoint,
            Endpoint::Tcp {
                bind: "0.0.0.0".to_owned(),
                port: 8891
            }
        );
        assert!(build_client(&endpoint, 1_000).is_ok());
    }

    #[test]
    fn missing_socket_fails_before_connecting() {
        let endpoint = Endpoint::Unix {
            socket: PathBuf::from("/nonexistent/rbw-broker.sock"),
        };
        match build_client(&endpoint, 1_000) {
            Ok(_) => panic!("socket 不存在时不应构造成功"),
            Err(error) => assert!(error.to_string().contains("不存在"), "{error}"),
        }
    }

    #[test]
    fn secret_response_debug_is_redacted() {
        let response = SecretResponse {
            secret: "demo".to_owned(),
            value: "s3cr3t".to_owned(),
        };
        let text = format!("{response:?}");
        assert!(!text.contains("s3cr3t"), "{text}");
        assert!(text.contains("demo"));
    }

    #[tokio::test]
    async fn tcp_client_cannot_fetch_secrets() {
        let client = BrokerClient::new(
            Endpoint::Tcp {
                bind: "127.0.0.1".to_owned(),
                port: 1,
            },
            100,
        )
        .unwrap();
        let error = client.get_secret("demo", "sb_a_x").await.unwrap_err();
        assert!(error.to_string().contains("unix-socket"), "{error}");
    }
}
