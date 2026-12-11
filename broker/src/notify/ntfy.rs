#![allow(dead_code)]
//! ntfy 通知渠道。
//!
//! 形状（与 ntfy 的 JSON 发布接口对应）：
//!
//! ```text
//! POST {base}/{topic}
//! Authorization: Bearer <token>        # 只有配置了才带；永不进 URL
//! Priority: 4
//! Tags: bell,lock
//! Title: rbw-broker: 待审批请求
//! {"topic":"…","message":"…","title":"…","priority":4,"tags":["bell","lock"]}
//! ```
//!
//! 两条硬约束：
//! 1. **主题必须由配置给定**，不接受请求里的输入，否则调用方能把通知发到任意 topic；
//! 2. 正文只能来自 [`Notification::render`]，该函数已保证不含凭据形态的串。

use super::{Notification, Notifier};
use crate::domain::SecretValue;
use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use serde::Serialize;
use std::sync::Arc;

/// ntfy 发布请求的 JSON 体。字段名与 ntfy 文档一致。
#[derive(Debug, Serialize, PartialEq)]
pub struct PublishBody {
    pub topic: String,
    pub message: String,
    pub title: String,
    pub priority: u8,
    pub tags: Vec<String>,
}

/// 发布时附带的固定元数据。集中在这里，测试才能断言"发出去的是什么"。
///
/// `title` 同时进 JSON body 与 `Title` 头。**头部必须是 ASCII**：HTTP 头不能直接
/// 携带 UTF-8，中文标题会让请求在 `failed to parse header value` 处失败，而通知
/// 又恰好是"失败也不该影响主流程"的路径，于是很容易被悄悄吞掉。
pub const TITLE: &str = "rbw-broker: pending approval";
pub const PRIORITY: u8 = 4;
pub const TAGS: [&str; 2] = ["bell", "lock"];

pub fn body_for(topic: &str, notification: &Notification) -> PublishBody {
    PublishBody {
        topic: topic.to_owned(),
        message: notification.render(),
        // body 里可以用中文标题，但为了与头部一致、减少两处漂移，这里共用同一个值。
        title: TITLE.to_owned(),
        priority: PRIORITY,
        tags: TAGS.iter().map(|tag| (*tag).to_owned()).collect(),
    }
}

#[derive(Clone)]
pub struct NtfyNotifier {
    client: reqwest::Client,
    base: String,
    topic: String,
    token: Option<Arc<SecretValue>>,
}

impl std::fmt::Debug for NtfyNotifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NtfyNotifier")
            .field("base", &self.base)
            .field("topic", &self.topic)
            .field("has_token", &self.token.is_some())
            .finish_non_exhaustive()
    }
}

impl NtfyNotifier {
    /// `base` 形如 `https://ntfy.sh` 或自建实例的根地址。
    pub fn new(
        base: impl Into<String>,
        topic: impl Into<String>,
        token: Option<SecretValue>,
    ) -> Result<Self> {
        Self::with_client(default_client()?, base, topic, token)
    }

    /// 允许注入客户端（测试用 mock / 复用 `HttpBackend` 的连接池）。
    pub fn with_client(
        client: reqwest::Client,
        base: impl Into<String>,
        topic: impl Into<String>,
        token: Option<SecretValue>,
    ) -> Result<Self> {
        let base = base.into();
        let topic = topic.into();
        validate_base(&base)?;
        validate_topic(&topic)?;
        Ok(Self {
            client,
            base,
            topic,
            token: token.map(Arc::new),
        })
    }

    pub fn topic(&self) -> &str {
        &self.topic
    }

    pub fn publish_url(&self) -> String {
        format!("{}/{}", self.base.trim_end_matches('/'), self.topic)
    }
}

/// 通知专用的 HTTP 客户端：**忽略进程环境里的代理**。
///
/// 这是踩出来的：CI 与构建机上常有 `http_proxy`，而 `reqwest::Client::new()`
/// 会读它。通知正文带着请求人与 secret 名字，被环境代理转发出去等于把审批上下文
/// 送去一个未声明的地方。自建 ntfy 若确实需要代理，应由部署方显式通过
/// `with_client` 注入客户端，这个决定不该由环境变量默默做出。
fn default_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .context("构建通知 HTTP 客户端失败")
}
fn validate_base(value: &str) -> Result<()> {
    let parsed = reqwest::Url::parse(value).context("ntfy base 不是合法 URL")?;
    if !matches!(parsed.scheme(), "http" | "https") {
        bail!("ntfy base 只支持 http/https");
    }
    // 凭据必须走 header；URL 里的 userinfo 会进访问日志。
    if !parsed.username().is_empty() || parsed.password().is_some() {
        bail!("ntfy base 不得内嵌凭据，请用 token 字段");
    }
    Ok(())
}

fn validate_topic(value: &str) -> Result<()> {
    if value.is_empty() {
        bail!("ntfy topic 不能为空");
    }
    // topic 会拼进 URL 路径，限制字符集避免路径注入与查询串注入。
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        bail!("ntfy topic 只允许字母、数字、`-` 与 `_`");
    }
    Ok(())
}

#[async_trait]
impl Notifier for NtfyNotifier {
    fn name(&self) -> &'static str {
        "ntfy"
    }

    async fn send(&self, notification: &Notification) -> Result<()> {
        let body = body_for(&self.topic, notification);
        let mut request = self
            .client
            .post(self.publish_url())
            .header("Priority", PRIORITY.to_string())
            .header("Tags", TAGS.join(","))
            .header("Title", TITLE)
            .json(&body);
        if let Some(token) = &self.token {
            request = request.bearer_auth(token.expose());
        }
        let response = request.send().await.context("发送 ntfy 通知失败")?;
        if !response.status().is_success() {
            // 不读响应体：ntfy 的错误体可能回显 topic 或正文。
            bail!("ntfy 返回 {}", response.status().as_u16());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Notification {
        Notification {
            request_id: "req-1".to_owned(),
            secret: "headscale-api".to_owned(),
            requested_ttl: 120,
            requester: "uid:1001".to_owned(),
            reason: "排查线上".to_owned(),
        }
    }

    #[test]
    fn publish_url_joins_without_double_slash() {
        let notifier = NtfyNotifier::new("https://ntfy.sh/", "rbw-test", None).unwrap();
        assert_eq!(notifier.publish_url(), "https://ntfy.sh/rbw-test");
        assert_eq!(notifier.topic(), "rbw-test");
        assert_eq!(notifier.name(), "ntfy");
    }

    #[test]
    fn body_carries_the_metadata_ntfy_expects() {
        let body = body_for("rbw-test", &sample());
        assert_eq!(body.topic, "rbw-test");
        assert_eq!(body.priority, PRIORITY);
        assert_eq!(body.tags, vec!["bell".to_owned(), "lock".to_owned()]);
        assert_eq!(body.title, TITLE);
        assert!(body.message.contains("req-1"));
        assert!(body.message.contains("headscale-api"));
    }

    #[test]
    fn body_never_carries_a_secret_value() {
        let body = body_for("rbw-test", &sample());
        let json = serde_json::to_string(&body).unwrap();
        assert!(!json.contains("sb_a_"), "{json}");
        assert!(!json.contains(crate::token::REQUEST_PREFIX), "{json}");
    }

    #[test]
    fn base_rejects_embedded_credentials() {
        let error = NtfyNotifier::new("https://user:pass@ntfy.sh", "t", None).unwrap_err();
        assert!(error.to_string().contains("凭据"), "{error}");
    }

    #[test]
    fn base_rejects_non_http_schemes() {
        assert!(NtfyNotifier::new("file:///tmp/x", "t", None).is_err());
        assert!(NtfyNotifier::new("not a url", "t", None).is_err());
    }

    #[test]
    fn topic_rejects_path_and_query_tricks() {
        for topic in ["", "a/b", "a?b=1", "a b", "../etc", "a#frag"] {
            assert!(
                NtfyNotifier::new("https://ntfy.sh", topic, None).is_err(),
                "{topic:?} 应被拒绝"
            );
        }
        assert!(NtfyNotifier::new("https://ntfy.sh", "rbw_broker-1", None).is_ok());
    }

    #[test]
    fn debug_never_prints_the_token() {
        let notifier = NtfyNotifier::new(
            "https://ntfy.sh",
            "t",
            Some(SecretValue::new("tk_secret".into())),
        )
        .unwrap();
        let text = format!("{notifier:?}");
        assert!(!text.contains("tk_secret"), "{text}");
        assert!(text.contains("has_token: true"), "{text}");
    }
}
