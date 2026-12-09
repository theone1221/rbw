#![allow(dead_code)]
//! HTTP 状态码映射用的错误分类。
//!
//! `feat/broker-v0.1` 的 `AgentBackend` 只返回 `anyhow`，导致"未解锁 / 不存在 /
//! 字段缺失 / 超时 / 上游失败"在 HTTP 层无法区分。新线用显式枚举收口。

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    /// 调用方凭证缺失或格式错误。
    Unauthorized,
    /// 凭证/请求存在，但不属于当前 principal 或已失效。
    Forbidden,
    /// 密钥或请求不存在。
    NotFound,
    /// 后端未解锁。
    Locked,
    /// 后端或配置拒绝该操作（tier、approval 等）。
    Conflict,
    /// 上游超时。
    Timeout,
    /// 后端不可用或返回了无法识别的失败。
    Upstream,
    /// broker 内部错误。
    Internal,
}

impl ErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unauthorized => "unauthorized",
            Self::Forbidden => "forbidden",
            Self::NotFound => "not-found",
            Self::Locked => "locked",
            Self::Conflict => "conflict",
            Self::Timeout => "timeout",
            Self::Upstream => "upstream",
            Self::Internal => "internal",
        }
    }

    pub fn status(self) -> u16 {
        match self {
            Self::Unauthorized => 401,
            Self::Forbidden => 403,
            Self::NotFound => 404,
            Self::Locked | Self::Upstream => 503,
            Self::Conflict => 409,
            Self::Timeout => 504,
            Self::Internal => 500,
        }
    }
}

fn classify(message: &str) -> ErrorCode {
    let lower = message.to_ascii_lowercase();
    if lower.contains("未解锁") || lower.contains("locked") {
        ErrorCode::Locked
    } else if lower.contains("超时") || lower.contains("timed out") {
        ErrorCode::Timeout
    } else if ["不存在", "not found", "no such", "为空", "empty"]
        .iter()
        .any(|needle| lower.contains(needle))
    {
        ErrorCode::NotFound
    } else {
        ErrorCode::Upstream
    }
}

#[derive(Debug)]
pub struct Error {
    code: ErrorCode,
    message: String,
}

impl Error {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn code(&self) -> ErrorCode {
        self.code
    }

    pub fn status(&self) -> u16 {
        self.code.status()
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.message)
    }
}

impl std::error::Error for Error {}

impl From<anyhow::Error> for Error {
    fn from(error: anyhow::Error) -> Self {
        let message = error.to_string();
        Self::new(classify(&message), message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statuses_are_stable() {
        assert_eq!(ErrorCode::Unauthorized.status(), 401);
        assert_eq!(ErrorCode::Forbidden.status(), 403);
        assert_eq!(ErrorCode::NotFound.status(), 404);
        assert_eq!(ErrorCode::Conflict.status(), 409);
        assert_eq!(ErrorCode::Internal.status(), 500);
        assert_eq!(ErrorCode::Locked.status(), 503);
        assert_eq!(ErrorCode::Upstream.status(), 503);
        assert_eq!(ErrorCode::Timeout.status(), 504);
    }

    #[test]
    fn classifies_backend_messages() {
        let error = Error::from(anyhow::anyhow!("rbw 未解锁"));
        assert_eq!(error.status(), 503);

        let error = Error::from(anyhow::anyhow!("rbw get 超时"));
        assert_eq!(error.status(), 504);

        let error = Error::from(anyhow::anyhow!("secret 不存在"));
        assert_eq!(error.status(), 404);

        let error = Error::from(anyhow::anyhow!("rbw get 返回为空"));
        assert_eq!(error.status(), 404);

        let error = Error::from(anyhow::anyhow!("connection refused"));
        assert_eq!(error.status(), 503);
    }

    #[test]
    fn display_is_prefixed_with_code() {
        let error = Error::new(ErrorCode::Conflict, "high 需要审批");
        assert_eq!(error.to_string(), "conflict: high 需要审批");
        assert_eq!(error.code().as_str(), "conflict");
    }
}
