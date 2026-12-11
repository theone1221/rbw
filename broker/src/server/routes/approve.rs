#![allow(dead_code)]
//! `POST /approve`、`POST /deny` —— 审批与拒绝。
//!
//! 审批人不得是请求人本人（`store::model::approve_state` 已强制）；
//! 这里只负责身份、参数与审计。

use super::issue::require_admin;
use super::{error_response, from_anyhow, no_principal};
use crate::domain::Mode;
use crate::error::ErrorCode;
use crate::peer::PrincipalExt;
use crate::server::AppState;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
#[allow(unused_imports)]
use axum::response::IntoResponse as _;
use axum::response::Response;
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::Arc;

#[derive(Debug, Deserialize)]
pub struct ApproveBody {
    pub request_id: String,
    /// 审批人允许的有效期；不得大于申请值。
    #[serde(default)]
    pub approved_ttl: Option<i64>,
    /// `single` / `reuse`；high 档需显式传 `reuse` 才会生效。
    #[serde(default)]
    pub mode: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct DenyBody {
    pub request_id: String,
}

#[derive(Debug, Serialize)]
pub struct ApproveResponse {
    pub request_id: String,
    pub state: &'static str,
    pub approved_ttl: i64,
    pub mode: &'static str,
    pub expires_at: i64,
}

pub async fn approve(
    State(state): State<Arc<AppState>>,
    principal: PrincipalExt,
    Json(body): Json<ApproveBody>,
) -> Response {
    let Some(caller) = principal.0.as_ref() else {
        return no_principal();
    };
    if let Err(response) = require_admin(&state, caller) {
        return response;
    }

    let Ok(mode) = body.mode.as_deref().map(Mode::parse).transpose() else {
        return error_response(ErrorCode::Conflict);
    };

    let now = crate::audit::now();
    let approval = match state
        .store
        .approve(&body.request_id, caller, body.approved_ttl, mode, now)
    {
        Ok(approval) => approval,
        Err(error) => return from_anyhow(&error),
    };

    if let Err(error) = state.audit().emit(
        "approve",
        json!({
            "request_id": body.request_id,
            "approver": caller.to_string(),
            "approved_ttl": approval.grant.ttl,
            "mode": approval.grant.mode.as_str(),
        }),
    ) {
        return from_anyhow(&error);
    }

    (
        StatusCode::OK,
        Json(ApproveResponse {
            request_id: approval.row.id,
            state: approval.row.state.as_str(),
            approved_ttl: approval.grant.ttl,
            mode: approval.grant.mode.as_str(),
            expires_at: approval.row.expires_at,
        }),
    )
        .into_response()
}

pub async fn deny(
    State(state): State<Arc<AppState>>,
    principal: PrincipalExt,
    Json(body): Json<DenyBody>,
) -> Response {
    let Some(caller) = principal.0.as_ref() else {
        return no_principal();
    };
    if let Err(response) = require_admin(&state, caller) {
        return response;
    }

    let now = crate::audit::now();
    let row = match state.store.deny(&body.request_id, caller, now) {
        Ok(row) => row,
        Err(error) => return from_anyhow(&error),
    };

    if let Err(error) = state.audit().emit(
        "deny",
        json!({
            "request_id": body.request_id,
            "approver": caller.to_string(),
        }),
    ) {
        return from_anyhow(&error);
    }

    (
        StatusCode::OK,
        Json(json!({ "request_id": row.id, "state": row.state.as_str() })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_mode_is_rejected_before_touching_the_store() {
        // 这里只验证解析口径：非法 mode 不能在审批逻辑里被静默当成 single。
        assert!(Mode::parse("forever").is_err());
        assert_eq!(Mode::parse("reuse").unwrap(), Mode::Reuse);
    }
}
