#![allow(dead_code)]
//! 审批通知。通知只带"有请求待处理"这层信息，**永远不含 secret 值**。
//!
//! - [`Notifier`]：一个 `send` 就够用，实现方负责自己的重试与超时；
//! - [`RecordingNotifier`]：记录型实现，让审批流程可以脱网测试；
//! - [`ntfy::NtfyNotifier`]：真实渠道。

pub mod ntfy;

#[allow(unused_imports)]
pub use ntfy::NtfyNotifier;

/// 共享句柄：`serve` 与 `AppState` 只拿 `Arc<dyn Notifier>`。
pub type NotifierHandle = std::sync::Arc<dyn Notifier>;

use async_trait::async_trait;
use std::sync::Mutex;

/// 一条审批通知。字段刻意保守：只有定位信息，没有密钥内容。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notification {
    /// 请求 id，审批端用它定位。
    pub request_id: String,
    /// secret 的逻辑名（不是命令行里的定位串）。
    pub secret: String,
    pub requested_ttl: i64,
    pub requester: String,
    /// 调用方自述理由；可能为空。
    pub reason: String,
}

impl Notification {
    /// 渲染成人可读的纯文本。任何字段都不允许出现密钥值。
    pub fn render(&self) -> String {
        let reason = if self.reason.is_empty() {
            "-".to_owned()
        } else {
            self.reason.clone()
        };
        format!(
            "待审批请求 {}\nsecret: {}\nttl: {}s\n申请人: {}\n理由: {reason}",
            self.request_id, self.secret, self.requested_ttl, self.requester
        )
    }

    /// 自检：渲染结果里不得出现形似凭据的串。
    pub fn looks_clean(&self) -> bool {
        let text = self.render();
        !crate::token::looks_like_token(&text) && !text.contains(crate::token::REQUEST_PREFIX)
    }
}

#[async_trait]
pub trait Notifier: Send + Sync {
    fn name(&self) -> &'static str;
    async fn send(&self, notification: &Notification) -> anyhow::Result<()>;
}

/// 记录型通知器：把通知留在内存里，供测试断言，不产生任何外部副作用。
#[derive(Debug, Default)]
pub struct RecordingNotifier {
    sent: Mutex<Vec<Notification>>,
    fail: bool,
}

impl RecordingNotifier {
    pub fn new() -> Self {
        Self::default()
    }

    /// 模拟投递失败，用于验证"通知失败不影响审批流程本身"。
    pub fn failing() -> Self {
        Self {
            sent: Mutex::new(Vec::new()),
            fail: true,
        }
    }

    pub fn sent(&self) -> Vec<Notification> {
        self.sent
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }
}

#[async_trait]
impl Notifier for RecordingNotifier {
    fn name(&self) -> &'static str {
        "recording"
    }

    async fn send(&self, notification: &Notification) -> anyhow::Result<()> {
        if self.fail {
            anyhow::bail!("notifier 配置为失败（测试用）");
        }
        let mut guard = self
            .sent
            .lock()
            .map_err(|_| anyhow::anyhow!("通知记录锁已中毒"))?;
        guard.push(notification.clone());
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
    fn render_includes_the_decision_inputs() {
        let text = sample().render();
        assert!(text.contains("req-1"));
        assert!(text.contains("headscale-api"));
        assert!(text.contains("120s"));
        assert!(text.contains("uid:1001"));
        assert!(text.contains("排查线上"));
    }

    #[test]
    fn empty_reason_is_rendered_as_a_dash() {
        let mut notification = sample();
        notification.reason = String::new();
        assert!(notification.render().contains("理由: -"));
    }

    #[test]
    fn render_never_contains_credentials() {
        let notification = sample();
        assert!(notification.looks_clean());
        let text = notification.render();
        assert!(!text.contains("sb_a_"));
        assert!(!text.contains(crate::token::REQUEST_PREFIX));
    }

    #[tokio::test]
    async fn recording_notifier_keeps_what_it_sent() {
        let notifier = RecordingNotifier::new();
        notifier.send(&sample()).await.unwrap();
        let sent = notifier.sent();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].request_id, "req-1");
    }

    #[tokio::test]
    async fn failing_notifier_surfaces_the_error() {
        let notifier = RecordingNotifier::failing();
        assert!(notifier.send(&sample()).await.is_err());
        assert_eq!(notifier.sent().len(), 0);
    }
}
