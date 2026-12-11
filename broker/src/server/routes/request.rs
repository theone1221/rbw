#![allow(dead_code)]
//! `POST /request`、`GET /request/{id}` —— high 档申请与状态轮询。

use super::{error_response, from_anyhow, no_principal};
use crate::error::ErrorCode;
use crate::peer::PrincipalExt;
use crate::server::AppState;
use crate::store::IssueRequest;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::response::Response;
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::Arc;

#[derive(Debug, Deserialize)]
pub struct RequestBody {
    pub secret: String,
    #[serde(default)]
    pub ttl: i64,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Serialize)]
pub struct RequestSummary {
    pub id: String,
    pub secret: String,
    pub state: &'static str,
    pub requested_ttl: i64,
    pub approved_ttl: i64,
    pub mode: &'static str,
    pub expires_at: i64,
    /// 真表示这次新建；假表示命中了窗口内的已有请求。
    pub created: bool,
}

pub async fn handle(
    State(state): State<Arc<AppState>>,
    principal: PrincipalExt,
    Json(body): Json<RequestBody>,
) -> Response {
    let Some(requester) = principal.0.as_ref() else {
        return no_principal();
    };
    let Some(spec) = state.config.secret(&body.secret) else {
        return error_response(ErrorCode::NotFound);
    };
    let Ok(tier) = spec.tier() else {
        return error_response(ErrorCode::Internal);
    };
    // 只有 high 需要审批；medium/low 走 /issue。
    if !tier.requires_approval() {
        return error_response(ErrorCode::Conflict);
    }

    let now = crate::audit::now();
    let (row, created) = match state.store.request(
        &IssueRequest {
            requester,
            secret: &body.secret,
            tier,
            requested_ttl: body.ttl,
            label: &body.label,
            reason: &body.reason,
            force: false,
        },
        now,
    ) {
        Ok(result) => result,
        Err(error) => return from_anyhow(&error),
    };

    if created {
        // 通知失败不能让申请消失：申请已经落库，通知只是尽力而为。
        let notification = crate::notify::Notification {
            request_id: row.id.clone(),
            secret: row.secret.clone(),
            requested_ttl: row.requested_ttl,
            requester: row.requester.to_string(),
            reason: row.reason.clone(),
        };
        if let Err(error) = state.notifier.send(&notification).await {
            log::warn!("审批通知发送失败（申请已落库）: {error:#}");
        }
        if let Err(error) = state.audit().emit(
            "request",
            json!({
                "request_id": row.id,
                "secret": body.secret,
                "requester": requester.to_string(),
                "requested_ttl": row.requested_ttl,
            }),
        ) {
            return from_anyhow(&error);
        }
    }

    (
        if created {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        },
        Json(summary(&row, created)),
    )
        .into_response()
}

pub async fn status(
    State(state): State<Arc<AppState>>,
    principal: PrincipalExt,
    Path(id): Path<String>,
) -> Response {
    let Some(requester) = principal.0.as_ref() else {
        return no_principal();
    };
    let row = match state.store.store().find_request(&id) {
        Ok(Some(row)) => row,
        Ok(None) => return error_response(ErrorCode::NotFound),
        Err(error) => return from_anyhow(&error),
    };
    // 只看自己的申请：别人的请求 id 即使猜到也拿不到内容。
    if row.requester != *requester {
        return error_response(ErrorCode::NotFound);
    }
    (StatusCode::OK, Json(summary(&row, false))).into_response()
}

fn summary(row: &crate::store::RequestRow, created: bool) -> RequestSummary {
    RequestSummary {
        id: row.id.clone(),
        secret: row.secret.clone(),
        state: row.state.as_str(),
        requested_ttl: row.requested_ttl,
        approved_ttl: row.approved_ttl,
        mode: row.mode.as_str(),
        expires_at: row.expires_at,
        created,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{Mode, Principal, Tier};
    use crate::store::{RequestRow, RequestState};

    fn row() -> RequestRow {
        RequestRow {
            id: "req-1".to_owned(),
            secret: "hq".to_owned(),
            requester: Principal::parse("uid:1001").unwrap(),
            approver: None,
            tier: Tier::High,
            force: false,
            label: String::new(),
            reason: String::new(),
            state: RequestState::Pending,
            created_at: 0,
            expires_at: 300,
            requested_ttl: 120,
            approved_ttl: 0,
            mode: Mode::Single,
            approved_at: None,
            consumed_at: None,
            superseded_by: None,
        }
    }

    #[test]
    fn summary_exposes_state_without_secret_material() {
        let summary = summary(&row(), true);
        assert_eq!(summary.state, "pending");
        assert_eq!(summary.requested_ttl, 120);
        assert!(summary.created);
        // 摘要里没有 token / 值这类字段，序列化后也不该出现。
        let json = serde_json::to_string(&summary).unwrap();
        assert!(!json.contains("sb_a_"), "{json}");
    }
}
