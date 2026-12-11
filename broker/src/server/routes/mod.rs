#![allow(dead_code)]
//! 业务路由（只在 Unix socket 上挂载）。
//!
//! 目录划分是为了让并行分支各占一个文件、互不改动：
//!
//! - [`issue`]：管理员签发凭证；
//! - [`request`]：client 发起 high 档申请、轮询状态；
//! - [`approve`]：审批与拒绝；
//! - [`secret`]：拿凭证换取密钥值。
//!
//! 每个 handler 都走同一条身份链路：`PrincipalExt`（连接时快照）→ 校验 →
//! `store::StoreService`（状态机）→ `backend`（取密钥）。**任何一层都没准备好时
//! 必须拒绝**，不能退回"没有 principal 就放行"。

pub mod approve;
pub mod issue;
pub mod request;
pub mod secret;

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

/// 统一的错误响应：`code` 是稳定的机器可读串，`message` 给人看。
///
/// 刻意不回显请求参数或任何密钥内容——路由层拿到的名字已经在前面校验过，
/// 但错误信息仍然只写代码，避免把用户输入原样反射回客户端。
pub fn error_response(code: crate::error::ErrorCode) -> Response {
    (
        StatusCode::from_u16(code.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        Json(json!({ "code": code.as_str() })),
    )
        .into_response()
}

/// 把 `anyhow::Error` 收敛成响应：优先用错误自带的 `ErrorCode`。
pub fn from_anyhow(error: &anyhow::Error) -> Response {
    let code = match error.downcast_ref::<crate::error::Error>() {
        Some(mapped) => mapped.code(),
        // 没有显式分类的错误一律按内部错误处理，不猜成上层错误。
        None => crate::error::ErrorCode::Internal,
    };
    error_response(code)
}

/// 连接身份缺失时的响应。业务路由不允许没有 principal 的调用。
pub fn no_principal() -> Response {
    error_response(crate::error::ErrorCode::Unauthorized)
}

/// 业务路由：`/issue`、`/request`、`/approve`、`/deny`、`/secret/<name>`。
pub fn router(state: crate::server::AppState) -> axum::Router {
    axum::Router::new()
        .route("/issue", axum::routing::post(issue::handle))
        .route("/request", axum::routing::post(request::handle))
        .route("/request/{id}", axum::routing::get(request::status))
        .route("/approve", axum::routing::post(approve::approve))
        .route("/deny", axum::routing::post(approve::deny))
        .route("/secret/{name}", axum::routing::get(secret::handle))
        .with_state(std::sync::Arc::new(state))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorCode;

    #[test]
    fn error_response_carries_code_and_status() {
        let response = error_response(ErrorCode::NotFound);
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let response = error_response(ErrorCode::Unauthorized);
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn typed_errors_keep_their_code() {
        let error = anyhow::Error::new(crate::error::Error::new(
            ErrorCode::Conflict,
            "self approval",
        ));
        assert_eq!(from_anyhow(&error).status(), StatusCode::CONFLICT);
    }

    #[test]
    fn untyped_errors_are_internal_not_upstream() {
        // 关键：没有显式分类时不能"猜"成上游错误，否则状态码会误导客户端。
        assert_eq!(
            from_anyhow(&anyhow::anyhow!("something broke")).status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    #[test]
    fn missing_principal_is_unauthorized() {
        assert_eq!(no_principal().status(), StatusCode::UNAUTHORIZED);
    }
}
