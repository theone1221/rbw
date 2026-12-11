#![allow(dead_code)]
//! `GET /secret/{name}` —— 用访问凭证换取密钥值。
//!
//! S6：凭证的 principal 必须等于**连接** principal。两者不一致时回 403 而不是
//! 404——凭证确实存在，只是不属于你，隐藏这一点没有安全收益，反而难排查。

use super::{error_response, from_anyhow, no_principal};
use crate::domain::{Principal, SecretRef};
use crate::error::ErrorCode;
use crate::peer::PrincipalExt;
use crate::server::AppState;
use crate::store::Admission;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::response::Response;
use axum::Json;
use serde_json::json;
use std::sync::Arc;

/// 只认 `Authorization: Bearer <token>`；不接受查询参数里的 token
/// （会被访问日志记住）。
pub fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let value = headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?;
    value.strip_prefix("Bearer ").map(str::trim)
}

pub async fn handle(
    State(state): State<Arc<AppState>>,
    principal: PrincipalExt,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Some(caller) = principal.0.as_ref() else {
        return no_principal();
    };
    let Some(token) = bearer_token(&headers) else {
        return error_response(ErrorCode::Unauthorized);
    };

    let Some(spec) = state.config.secret(&name) else {
        return error_response(ErrorCode::NotFound);
    };
    let Ok(tier) = spec.tier() else {
        return error_response(ErrorCode::Internal);
    };

    let now = crate::audit::now();
    let (admission, token_row) = match state.store.admit_token(token, caller, now) {
        Ok(result) => result,
        Err(error) => return from_anyhow(&error),
    };
    let Admission::Allow { .. } = admission else {
        if let Admission::Deny(reason) = admission {
            let _ = state.audit().emit(
                "fetch-denied",
                json!({ "secret": name, "principal": caller.to_string(), "reason": reason }),
            );
        }
        return error_response(ErrorCode::Unauthorized);
    };

    // 凭证绑定的是某个逻辑 secret；换了名字不能用同一张凭证。
    let bound = token_row.as_ref().map(|row| row.secret.as_str());
    if bound != Some(name.as_str()) {
        let _ = state.audit().emit(
            "fetch-denied",
            json!({ "secret": name, "principal": caller.to_string(), "reason": "secret-mismatch" }),
        );
        return error_response(ErrorCode::Forbidden);
    }

    let reference = SecretRef::from_spec(&name, spec);
    let value = match crate::commands::fetch(
        &state.config,
        state.backend.as_ref(),
        &name,
        &reference,
        tier,
    )
    .await
    {
        Ok(value) => value,
        Err(error) => return from_anyhow(&error),
    };

    if let Err(error) = state.audit().emit(
        "fetch",
        json!({
            "secret": name,
            "tier": tier.as_str(),
            "principal": caller.to_string(),
            "token_id": token_row.as_ref().map(|row| row.id.clone()),
        }),
    ) {
        return from_anyhow(&error);
    }

    (
        StatusCode::OK,
        Json(json!({ "secret": name, "value": value.expose() })),
    )
        .into_response()
}

/// 校验凭证被授权给逻辑 secret `name`；供 handler 与测试共用。
pub fn is_bound_to(token_secret: &str, name: &str) -> bool {
    token_secret == name
}

/// 供测试用：构造调用者 principal。
pub fn caller(text: &str) -> Option<Principal> {
    Principal::parse(text).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn headers(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            HeaderValue::from_str(value).unwrap(),
        );
        headers
    }

    #[test]
    fn bearer_is_read_from_the_header_only() {
        assert_eq!(bearer_token(&headers("Bearer sb_a_abc")), Some("sb_a_abc"));
        assert_eq!(bearer_token(&headers("Basic abc")), None);
        assert_eq!(bearer_token(&HeaderMap::new()), None);
    }

    #[test]
    fn binding_compares_logical_names() {
        assert!(is_bound_to("demo", "demo"));
        assert!(!is_bound_to("demo", "other"));
    }
}
