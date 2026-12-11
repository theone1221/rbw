#![allow(dead_code)]
//! `POST /issue` —— 管理员签发凭证。
//!
//! 权限模型：`config.admin_principal` 非空时，只有该 principal 能签发。
//! 为空（M3 之前的默认）时**不开放**，而不是"谁都能签发"——签发能直接拿到
//! 密钥，默认放行是最糟的失败模式。

use super::{error_response, from_anyhow, no_principal};
use crate::domain::{Mode, Principal};
use crate::error::ErrorCode;
use crate::peer::PrincipalExt;
use crate::server::AppState;
use crate::store::IssueSpec;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::response::Response;
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::Arc;

#[derive(Debug, Deserialize)]
pub struct IssueBody {
    pub secret: String,
    /// 目标调用者，形如 `uid:1001`。
    pub principal: String,
    /// 有效期（秒），按 tier 上限截断。
    #[serde(default)]
    pub ttl: i64,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub reason: String,
    /// 只有 low 档（或经审批的 high）才有效；medium 恒为 single。
    #[serde(default)]
    pub mode: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct IssueResponse {
    pub token: String,
    pub token_id: String,
    pub secret: String,
    pub tier: &'static str,
    pub expires_at: i64,
    pub mode: &'static str,
}

/// 校验调用者是否为管理端。`admin_principal` 为空时一律拒绝。
pub fn require_admin(state: &AppState, caller: &Principal) -> Result<(), Response> {
    if state.config.admin_principal.is_empty() {
        return Err(error_response(ErrorCode::Forbidden));
    }
    let admin = Principal::parse(&state.config.admin_principal)
        .map_err(|_| error_response(ErrorCode::Internal))?;
    if *caller != admin {
        return Err(error_response(ErrorCode::Forbidden));
    }
    Ok(())
}

pub async fn handle(
    State(state): State<Arc<AppState>>,
    principal: PrincipalExt,
    Json(body): Json<IssueBody>,
) -> Response {
    let Some(caller) = principal.0.as_ref() else {
        return no_principal();
    };
    if let Err(response) = require_admin(&state, caller) {
        return response;
    }

    let Some(spec) = state.config.secret(&body.secret) else {
        return error_response(ErrorCode::NotFound);
    };
    let Ok(tier) = spec.tier() else {
        return error_response(ErrorCode::Internal);
    };
    // high 只能通过 /request → /approve 拿到，不能直接签发。
    if tier.requires_approval() {
        return error_response(ErrorCode::Conflict);
    }
    let Ok(target) = Principal::parse(&body.principal) else {
        return error_response(ErrorCode::Conflict);
    };
    let Ok(mode) = body.mode.as_deref().map(Mode::parse).transpose() else {
        return error_response(ErrorCode::Conflict);
    };

    let now = crate::audit::now();
    let issued = match state.store.issue(
        &IssueSpec {
            secret: &body.secret,
            tier,
            ttl: body.ttl,
            label: &body.label,
            reason: &body.reason,
            force: false,
            mode,
        },
        &target,
        caller,
        now,
    ) {
        Ok(issued) => issued,
        Err(error) => return from_anyhow(&error),
    };

    if let Err(error) = state.audit().emit(
        "issue",
        json!({
            "secret": body.secret,
            "tier": tier.as_str(),
            "principal": target.to_string(),
            "issuer": caller.to_string(),
            "token_id": issued.token_id,
            "mode": issued.row.mode().as_str(),
        }),
    ) {
        return from_anyhow(&error);
    }

    let token_id = issued.row.id.clone();
    let expires_at = issued.row.expires_at;
    let mode_name = issued.row.mode().as_str();
    (
        StatusCode::CREATED,
        Json(IssueResponse {
            token: issued.token,
            token_id,
            secret: body.secret,
            tier: tier.as_str(),
            expires_at,
            mode: mode_name,
        }),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SecretSpec;
    use crate::domain::{PrincipalKind, SecretRef, Tier};

    fn admin() -> Principal {
        Principal::new(PrincipalKind::Uid, "0")
    }

    #[test]
    fn admin_gate_is_closed_when_unconfigured() {
        let state = crate::server::test_support::state();
        let error = require_admin(&state, &admin()).unwrap_err();
        assert_eq!(error.status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn admin_gate_rejects_other_principals() {
        let state = crate::server::test_support::state_with_admin("uid:0");
        assert!(require_admin(&state, &admin()).is_ok());
        let stranger = Principal::new(PrincipalKind::Uid, "1001");
        assert!(require_admin(&state, &stranger).is_err());
    }

    #[test]
    fn secret_ref_is_built_from_the_config_spec() {
        let spec = SecretSpec {
            tier: "low".to_owned(),
            name: Some("vault:demo".to_owned()),
            ..Default::default()
        };
        let reference = SecretRef::from_spec("demo", &spec);
        assert_eq!(reference.target(), "demo");
        assert_eq!(Tier::parse(&spec.tier).unwrap(), Tier::Low);
    }
}
