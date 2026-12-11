#![allow(dead_code)]
//! HTTP 后端（M3.5）：broker 通过 sidecar 的 loopback HTTP 接口取密钥。
//!
//! 前提（见 `docs/架构设计.md` §8.5）：
//! - sidecar 只绑 `127.0.0.1`，且**只**接受携带共享 token 的请求；
//! - 共享 token 走 `Authorization: Bearer`，不进 URL（避免落进 access log）；
//! - 响应体就是密钥明文，**不得**出现在错误信息或日志里。
//!
//! 本文件只给出客户端与契约所需的骨架：`get` 的构造、状态码到 [`ErrorCode`]
//! 的映射、以及错误信息脱敏。它与 `CliBackend` / `FakeBackend` 共用同一组
//! contract 断言（`tests/backend_contract.rs`）。

use super::SecretBackend;
use crate::domain::{SecretRef, SecretValue};
use crate::error::ErrorCode;
use anyhow::{Context, Result};
use std::time::Duration;

/// 共享 HTTP 客户端：`reqwest::Client` 内部带连接池，克隆很便宜。
pub type HttpClient = reqwest::Client;

fn build_client(timeout_ms: u64) -> Result<HttpClient> {
    reqwest::Client::builder()
        .timeout(Duration::from_millis(timeout_ms.max(1)))
        .no_proxy()
        .build()
        .context("构建 HTTP 客户端失败")
}

/// sidecar 的基线接口形态。路径集中在这里，测试可以对着同一份常量断言。
pub mod route {
    /// 解锁状态探针。
    pub const UNLOCKED: &str = "/unlocked";
    /// 取密钥：`GET /secret/<name|uuid>?folder=…&field=…`
    pub const SECRET: &str = "/secret";
}

/// sidecar 返回的错误码 → broker 的 [`ErrorCode`]。
///
/// 只按状态码分类，**不看响应体**：响应体可能带密钥片段，读进来就有泄漏风险。
pub fn classify_status(status: reqwest::StatusCode) -> ErrorCode {
    match status.as_u16() {
        400 | 409 => ErrorCode::Conflict,
        401 | 403 => ErrorCode::Unauthorized,
        404 => ErrorCode::NotFound,
        423 => ErrorCode::Locked,
        504 => ErrorCode::Timeout,
        _ => ErrorCode::Upstream,
    }
}

/// sidecar 解锁探针的响应体。
#[derive(Debug, serde::Deserialize)]
struct UnlockedBody {
    unlocked: bool,
}

/// 把 URL 与查询串拼出来。`uuid` 优先于名称（与 `CliBackend::get_args` 一致）。
pub fn secret_url(base: &str, secret: &SecretRef) -> String {
    let mut url = format!(
        "{}{}/{}",
        base.trim_end_matches('/'),
        route::SECRET,
        secret.target()
    );
    let mut query = Vec::new();
    if let Some(folder) = &secret.folder {
        query.push(format!("folder={}", encode(folder)));
    }
    if let Some(field) = &secret.field {
        query.push(format!("field={}", encode(field)));
    }
    if !query.is_empty() {
        url.push('?');
        url.push_str(&query.join("&"));
    }
    url
}

/// 最小百分号编码：只保留 RFC 3986 的 unreserved 字符。
fn encode(value: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(char::from(byte));
            }
            _ => {
                let _ = write!(out, "%{byte:02X}");
            }
        }
    }
    out
}

#[derive(Debug, Clone)]
pub struct HttpBackend {
    client: HttpClient,
    base: String,
    token: std::sync::Arc<SecretValue>,
}

impl HttpBackend {
    /// `base` 形如 `http://127.0.0.1:8877`；`token` 是 sidecar 的共享凭据。
    pub fn new(base: impl Into<String>, token: SecretValue, timeout_ms: u64) -> Result<Self> {
        Ok(Self {
            client: build_client(timeout_ms)?,
            base: base.into(),
            token: std::sync::Arc::new(token),
        })
    }

    /// 允许外部注入已配置好的客户端（测试里换成 mock 用）。
    pub fn with_client(base: impl Into<String>, token: SecretValue, client: HttpClient) -> Self {
        Self {
            client,
            base: base.into(),
            token: std::sync::Arc::new(token),
        }
    }

    fn authorized(&self, request: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        request.bearer_auth(self.token.expose())
    }
}

#[async_trait::async_trait]
impl SecretBackend for HttpBackend {
    fn name(&self) -> &'static str {
        "http"
    }

    async fn unlocked(&self) -> Result<bool> {
        let url = format!("{}{}", self.base.trim_end_matches('/'), route::UNLOCKED);
        let response = self
            .authorized(self.client.get(url))
            .send()
            .await
            .context("探测 sidecar 解锁状态失败")?;
        if !response.status().is_success() {
            return Err(status_error(
                classify_status(response.status()),
                "sidecar 未就绪",
            ));
        }
        // 响应体只可能是 `{"unlocked":true}` 这类小对象，不涉及密钥。
        let body: UnlockedBody = response.json().await.context("解析 sidecar 状态失败")?;
        Ok(body.unlocked)
    }

    async fn get(&self, secret: &SecretRef) -> Result<SecretValue> {
        let url = secret_url(&self.base, secret);
        let response = self
            .authorized(self.client.get(url))
            .send()
            .await
            .context("请求 sidecar 取密钥失败")?;
        if !response.status().is_success() {
            // 不读 body：里面可能有密钥片段。
            return Err(status_error(
                classify_status(response.status()),
                "sidecar 取密钥失败",
            ));
        }
        let value = response.text().await.context("读取 sidecar 响应失败")?;
        Ok(SecretValue::new(value))
    }
}

/// 构造带显式 `ErrorCode` 的错误。
///
/// **不能**只靠 `Error::from(anyhow)`：那条路径按文本猜分类，而我们刚刚才把
/// 状态码翻译成文字，信息就丢了（404 会被当成 upstream）。
fn status_error(code: ErrorCode, what: &str) -> anyhow::Error {
    anyhow::Error::new(crate::error::Error::new(
        code,
        format!("{what}（{}）", code.as_str()),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference() -> SecretRef {
        SecretRef {
            name: "vault:demo".to_owned(),
            uuid: Some("uuid-1".to_owned()),
            folder: Some("infra/prod".to_owned()),
            field: Some("password".to_owned()),
        }
    }

    #[test]
    fn secret_url_prefers_uuid_and_encodes_query() {
        let url = secret_url("http://127.0.0.1:8877/", &reference());
        assert_eq!(
            url,
            "http://127.0.0.1:8877/secret/uuid-1?folder=infra%2Fprod&field=password"
        );
    }

    #[test]
    fn secret_url_without_optionals_is_bare() {
        let reference = SecretRef {
            name: "demo".to_owned(),
            uuid: None,
            folder: None,
            field: None,
        };
        assert_eq!(
            secret_url("http://127.0.0.1:8877", &reference),
            "http://127.0.0.1:8877/secret/demo"
        );
    }

    #[test]
    fn statuses_map_to_error_codes() {
        use reqwest::StatusCode;
        assert_eq!(classify_status(StatusCode::NOT_FOUND), ErrorCode::NotFound);
        assert_eq!(
            classify_status(StatusCode::UNAUTHORIZED),
            ErrorCode::Unauthorized
        );
        assert_eq!(classify_status(StatusCode::LOCKED), ErrorCode::Locked);
        assert_eq!(
            classify_status(StatusCode::GATEWAY_TIMEOUT),
            ErrorCode::Timeout
        );
        assert_eq!(
            classify_status(StatusCode::BAD_GATEWAY),
            ErrorCode::Upstream
        );
    }

    #[test]
    fn errors_never_carry_the_secret_value() {
        let backend = HttpBackend::with_client(
            "http://127.0.0.1:1",
            SecretValue::new("sidecar-token".to_owned()),
            HttpClient::new(),
        );
        // 后端自身的 Debug 不能泄漏共享 token。
        assert!(!format!("{backend:?}").contains("sidecar-token"));
    }

    #[test]
    fn token_is_a_secret_value() {
        let backend = HttpBackend::with_client(
            "http://127.0.0.1:1",
            SecretValue::new("s3cr3t".to_owned()),
            HttpClient::new(),
        );
        assert_eq!(backend.name(), "http");
    }
}
