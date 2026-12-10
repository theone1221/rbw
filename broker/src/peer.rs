#![allow(dead_code)]
//! 请求作用域内的连接身份。
//!
//! 这里只做**承载**，不决定身份怎么来：Unix socket 的 principal 由
//! [`crate::transport::unix::PeerUdsListener`] 在 accept 时快照后注入，
//! TCP 上没有身份，handler 拿到的是 [`PrincipalExt`]，`get` 返回 `None`。
//!
//! 之所以要包一层而不是直接用 `Option<Principal>`：`Option` 的 `Default` 是 `None`，
//! axum 的 `FromRequestParts for Option<T>` 会把"注入失败"悄悄变成"没有 principal"，
//! 于是拒绝逻辑会退化成放行。包装类型故意**不实现** `Default`，缺注入时直接报错。

use crate::domain::Principal;
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::StatusCode;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrincipalExt(pub Option<Principal>);

impl PrincipalExt {
    /// 取不到对端凭据时的占位值：不冒充任何身份。
    pub fn missing() -> Self {
        Self(None)
    }

    /// 明确拒绝没有身份的连接，返回给 HTTP 层的错误。
    pub fn require(&self) -> Result<&Principal, (StatusCode, &'static str)> {
        self.0.as_ref().ok_or((
            StatusCode::INTERNAL_SERVER_ERROR,
            "连接没有对端凭据（SO_PEERCRED 失败）",
        ))
    }
}

impl<S> FromRequestParts<S> for PrincipalExt
where
    S: Send + Sync,
{
    type Rejection = (StatusCode, &'static str);

    fn from_request_parts(
        parts: &mut Parts,
        _state: &S,
    ) -> impl std::future::Future<Output = Result<Self, Self::Rejection>> {
        let extracted = parts.extensions.get::<PrincipalExt>().cloned();
        async move {
            let ext = extracted.ok_or((
                StatusCode::INTERNAL_SERVER_ERROR,
                "连接没有注入 principal（只有 Unix socket 有连接身份）",
            ))?;
            ext.require()?;
            Ok(ext)
        }
    }
}

/// 判断一个请求是否带着连接身份；handler 用它决定要不要走 principal 校验。
pub fn principal_of(parts: &Parts) -> Option<&Principal> {
    parts
        .extensions
        .get::<PrincipalExt>()
        .and_then(|ext| ext.0.as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::extract::Request;
    use axum::http::Request as HttpRequest;

    async fn extract(request: Request) -> Result<PrincipalExt, (StatusCode, &'static str)> {
        let (mut parts, _body) = request.into_parts();
        PrincipalExt::from_request_parts(&mut parts, &()).await
    }

    fn request_with(principal: Option<Principal>) -> Request {
        let mut builder = HttpRequest::builder().uri("/health");
        if let Some(principal) = principal {
            builder = builder.extension(PrincipalExt(Some(principal)));
        }
        builder.body(Body::empty()).unwrap()
    }

    #[tokio::test]
    async fn injected_principal_is_returned() {
        let principal = Principal::parse("uid:1001").unwrap();
        let extracted = extract(request_with(Some(principal.clone())))
            .await
            .unwrap();
        assert_eq!(extracted.0, Some(principal));
    }

    #[tokio::test]
    async fn missing_principal_is_an_error_not_a_default() {
        let error = extract(request_with(None)).await.unwrap_err();
        assert_eq!(error.0, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(error.1.contains("principal"), "{error:?}");
    }

    #[tokio::test]
    async fn empty_peercred_is_rejected_too() {
        // 注入了一个「空身份」也必须拒绝，不能被当成合法调用者。
        let request = HttpRequest::builder()
            .uri("/health")
            .extension(PrincipalExt::missing())
            .body(Body::empty())
            .unwrap();
        let error = extract(request).await.unwrap_err();
        assert_eq!(error.0, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(error.1.contains("PEERCRED"), "{error:?}");
    }

    #[tokio::test]
    async fn principal_of_matches_the_extension() {
        let principal = Principal::parse("uid:0").unwrap();
        let (parts, _) = request_with(Some(principal.clone())).into_parts();
        assert_eq!(principal_of(&parts), Some(&principal));

        let (parts, _) = request_with(None).into_parts();
        assert_eq!(principal_of(&parts), None);
    }
}
