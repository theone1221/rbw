#![allow(dead_code)]
//! token/request 的存储模型与状态迁移规则。
//!
//! 这里只做纯计算，不碰数据库：`store` 里读写 SQL、`service` 里做事务编排，
//! 状态是否合法、凭证是否可兑现都在本模块判定，因此 Windows 上也能完整测试。

use crate::domain::ttl::reuse_expiry;
use crate::domain::{Mode, Principal, Tier};
use anyhow::{bail, Context, Result};
use std::fmt;

/// 取用凭证的判定结论。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// 允许取用；`new_expires_at` 为本次兑现后的有效期（`single` 即时作废）。
    Allow { new_expires_at: i64 },
    /// 仍然有效，但本次拒绝；附拒绝原因，用于审计。
    Deny(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestState {
    Pending,
    Approved,
    Denied,
    Expired,
    Consumed,
}

impl RequestState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Expired => "expired",
            Self::Consumed => "consumed",
        }
    }

    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "pending" => Ok(Self::Pending),
            "approved" => Ok(Self::Approved),
            "denied" => Ok(Self::Denied),
            "expired" => Ok(Self::Expired),
            "consumed" => Ok(Self::Consumed),
            other => bail!("未知请求状态 {other}"),
        }
    }
}

impl fmt::Display for RequestState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenRow {
    pub id: String,
    pub secret: String,
    pub tier: Tier,
    pub principal: Principal,
    pub label: String,
    pub issuer: Principal,
    pub reason: String,
    pub force: bool,
    pub created_at: i64,
    pub expires_at: i64,
    pub used_at: Option<i64>,
    pub revoked_at: Option<i64>,
    pub max_uses: i64,
    pub uses: i64,
    pub request_id: Option<String>,
}

impl TokenRow {
    pub fn mode(&self) -> Mode {
        if self.max_uses == 0 {
            Mode::Reuse
        } else {
            Mode::Single
        }
    }

    pub fn is_revoked(&self) -> bool {
        self.revoked_at.is_some()
    }

    /// 一次取用：principal 必须一致、未撤销、未过期、次数未用尽。
    ///
    /// `reuse` 每次都按 `now + tier_max` 重算有效期，长 TTL 变不成长效凭据。
    pub fn admit(&self, principal: &Principal, now: i64) -> Admission {
        if self.principal != *principal {
            return Admission::Deny("principal-mismatch");
        }
        if self.is_revoked() {
            return Admission::Deny("revoked");
        }
        if now >= self.expires_at {
            return Admission::Deny("expired");
        }
        if self.max_uses > 0 && self.uses >= self.max_uses {
            return Admission::Deny("exhausted");
        }
        if self.max_uses == 0 {
            return Admission::Allow {
                new_expires_at: reuse_expiry(self.expires_at, now, self.tier),
            };
        }
        Admission::Allow {
            new_expires_at: self.expires_at,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestRow {
    pub id: String,
    pub secret: String,
    pub requester: Principal,
    pub approver: Option<Principal>,
    pub tier: Tier,
    pub force: bool,
    pub label: String,
    pub reason: String,
    pub state: RequestState,
    pub created_at: i64,
    pub expires_at: i64,
    pub requested_ttl: i64,
    pub approved_ttl: i64,
    pub mode: Mode,
    pub approved_at: Option<i64>,
    pub consumed_at: Option<i64>,
    pub superseded_by: Option<String>,
}

/// 申请是否需要去重：状态仍活跃且未过期。
pub fn can_absorb(row: &RequestRow, now: i64) -> bool {
    matches!(row.state, RequestState::Pending | RequestState::Approved) && now < row.expires_at
}

/// pending → approved；被去重过、已过期、非 pending 一律拒绝。
pub fn approve_state(row: &RequestRow, approver: &Principal, now: i64) -> Result<()> {
    if row.superseded_by.is_some() {
        bail!("该请求已被新请求取代，不能审批");
    }
    if row.state == RequestState::Expired || now >= row.expires_at {
        bail!("请求已过期");
    }
    if row.state != RequestState::Pending {
        bail!("请求状态为 {}，只有 pending 可审批", row.state);
    }
    if *approver == row.requester {
        bail!("不允许自批：请求人 {} 不能审批自己的请求", row.requester);
    }
    Ok(())
}

/// pending → denied；只能拒绝仍在等待的请求。
pub fn deny_state(row: &RequestRow, approver: &Principal) -> Result<()> {
    if row.superseded_by.is_some() {
        bail!("该请求已被新请求取代");
    }
    if row.state != RequestState::Pending {
        bail!("请求状态为 {}，只有 pending 可拒绝", row.state);
    }
    if *approver == row.requester {
        bail!("不允许自拒：请求人 {} 不能处理自己的请求", row.requester);
    }
    Ok(())
}

/// 低于或等于 `now` 的 pending/approved 请求都应被标记为 `expired`。
pub fn should_expire(row: &RequestRow, now: i64) -> bool {
    matches!(row.state, RequestState::Pending | RequestState::Approved)
        && row.superseded_by.is_none()
        && now >= row.expires_at
}

/// 从 tier 推导凭据的 `max_uses`：`reuse` 为 0（有效期内容量无限），`single` 为 1。
pub fn max_uses_for(mode: Mode) -> i64 {
    match mode {
        Mode::Single => 1,
        Mode::Reuse => 0,
    }
}

/// 校验 token 行的形状，防止把坏数据写进库。
pub fn validate_token(row: &TokenRow) -> Result<()> {
    if row.id.is_empty() || row.secret.is_empty() {
        bail!("token id/secret 不能为空");
    }
    if row.max_uses < 0 {
        bail!("max_uses 不能为负");
    }
    if row.max_uses > 0 && row.uses > row.max_uses {
        bail!("uses 已超过 max_uses");
    }
    // `reuse` 只有 medium 没有审批环节，系统缺省层不允许；high/low 都可以由
    // 审批人（或管理员签发）显式批准，因此这里只挡住 medium。
    if row.tier == Tier::Medium && row.max_uses == 0 {
        bail!("{} 档没有审批环节，不允许 reuse", row.tier);
    }
    if row.expires_at <= row.created_at {
        bail!("expires_at 必须晚于 created_at");
    }
    Ok(())
}

impl TokenRow {
    pub fn describe(&self) -> String {
        format!(
            "{} {} tier={} principal={} mode={} expires_at={}",
            self.id,
            self.secret,
            self.tier,
            self.principal,
            self.mode().as_str(),
            self.expires_at
        )
    }
}

/// 把 SQL 层拿到的字符串收口成强类型。
pub fn parse_tier(value: &str) -> Result<Tier> {
    Tier::parse(value)
}

pub fn parse_principal(value: &str) -> Result<Principal> {
    Principal::parse(value).with_context(|| format!("principal 字段非法: {value}"))
}

pub fn parse_mode(value: &str) -> Result<Mode> {
    Mode::parse(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token(expires_at: i64, max_uses: i64, uses: i64) -> TokenRow {
        TokenRow {
            id: "t1".to_owned(),
            secret: "demo".to_owned(),
            tier: if max_uses == 0 { Tier::Low } else { Tier::High },
            principal: Principal::parse("uid:1001").unwrap(),
            label: String::new(),
            issuer: Principal::parse("uid:0").unwrap(),
            reason: String::new(),
            force: false,
            created_at: 0,
            expires_at,
            used_at: None,
            revoked_at: None,
            max_uses,
            uses,
            request_id: None,
        }
    }

    fn request(state: RequestState, requester: &str) -> RequestRow {
        RequestRow {
            id: "r1".to_owned(),
            secret: "demo".to_owned(),
            requester: Principal::parse(requester).unwrap(),
            approver: None,
            tier: Tier::High,
            force: false,
            label: String::new(),
            reason: String::new(),
            state,
            created_at: 0,
            expires_at: 300,
            requested_ttl: 300,
            approved_ttl: 0,
            mode: Mode::Single,
            approved_at: None,
            consumed_at: None,
            superseded_by: None,
        }
    }

    #[test]
    fn single_use_token_allows_exactly_one_call() {
        let owner = Principal::parse("uid:1001").unwrap();
        let row = token(100, 1, 0);
        assert_eq!(
            row.admit(&owner, 10),
            Admission::Allow {
                new_expires_at: 100
            }
        );
        let used = TokenRow {
            uses: 1,
            used_at: Some(10),
            ..row
        };
        assert_eq!(used.admit(&owner, 11), Admission::Deny("exhausted"));
    }

    #[test]
    fn reuse_token_recomputes_expiry_from_now() {
        let owner = Principal::parse("uid:1001").unwrap();
        let row = token(9_000_000, 0, 5);
        assert_eq!(row.mode(), Mode::Reuse);
        // now + low tier 上限（30 天）早于原有效期，于是被压到 2_592_100。
        assert_eq!(
            row.admit(&owner, 100),
            Admission::Allow {
                new_expires_at: 2_592_100
            }
        );
        let short = TokenRow {
            expires_at: 500,
            ..row
        };
        assert_eq!(
            short.admit(&owner, 100),
            Admission::Allow {
                new_expires_at: 500
            }
        );
    }

    #[test]
    fn admit_rejects_wrong_principal_revoked_and_expired() {
        let row = token(100, 1, 0);
        let stranger = Principal::parse("uid:1002").unwrap();
        assert_eq!(
            row.admit(&stranger, 10),
            Admission::Deny("principal-mismatch")
        );

        let revoked = TokenRow {
            revoked_at: Some(5),
            ..token(100, 1, 0)
        };
        assert_eq!(
            revoked.admit(&Principal::uid(1001), 10),
            Admission::Deny("revoked")
        );

        let expired = token(100, 1, 0);
        assert_eq!(
            expired.admit(&Principal::uid(1001), 100),
            Admission::Deny("expired")
        );
    }

    #[test]
    fn approve_requires_pending_and_rejects_self() {
        let admin = Principal::parse("uid:0").unwrap();
        approve_state(&request(RequestState::Pending, "uid:1001"), &admin, 10).unwrap();
        assert!(approve_state(&request(RequestState::Pending, "uid:0"), &admin, 10).is_err());
        assert!(approve_state(&request(RequestState::Approved, "uid:1001"), &admin, 10).is_err());
        assert!(approve_state(&request(RequestState::Denied, "uid:1001"), &admin, 10).is_err());
        assert!(approve_state(&request(RequestState::Pending, "uid:1001"), &admin, 300).is_err());

        let superseded = RequestRow {
            superseded_by: Some("r2".to_owned()),
            ..request(RequestState::Pending, "uid:1001")
        };
        assert!(approve_state(&superseded, &admin, 10).is_err());
    }

    #[test]
    fn deny_only_applies_to_pending() {
        let admin = Principal::parse("uid:0").unwrap();
        deny_state(&request(RequestState::Pending, "uid:1001"), &admin).unwrap();
        assert!(deny_state(&request(RequestState::Consumed, "uid:1001"), &admin).is_err());
        assert!(deny_state(&request(RequestState::Pending, "uid:0"), &admin).is_err());
    }

    #[test]
    fn dedupe_and_expiry_rules() {
        assert!(can_absorb(&request(RequestState::Pending, "uid:1"), 10));
        assert!(can_absorb(&request(RequestState::Approved, "uid:1"), 10));
        assert!(!can_absorb(&request(RequestState::Pending, "uid:1"), 300));
        assert!(!can_absorb(&request(RequestState::Consumed, "uid:1"), 10));
        assert!(should_expire(
            &request(RequestState::Approved, "uid:1"),
            300
        ));
        assert!(!should_expire(
            &request(RequestState::Denied, "uid:1"),
            9_999
        ));
        let superseded = RequestRow {
            superseded_by: Some("r2".to_owned()),
            ..request(RequestState::Pending, "uid:1")
        };
        assert!(!should_expire(&superseded, 9_999));
    }

    #[test]
    fn validate_token_guards_shape() {
        validate_token(&token(100, 1, 0)).unwrap();
        validate_token(&token(100, 0, 3)).unwrap();
        assert!(validate_token(&token(100, 1, 2)).is_err());
        assert!(validate_token(&token(100, -1, 0)).is_err());
        assert!(validate_token(&token(0, 1, 0)).is_err());
        let mut medium_reuse = token(100, 0, 0);
        medium_reuse.tier = Tier::Medium;
        assert!(validate_token(&medium_reuse).is_err());
        // high 由审批人显式批准 reuse，必须能落库。
        let mut high_reuse = token(100, 0, 0);
        high_reuse.tier = Tier::High;
        validate_token(&high_reuse).unwrap();
    }

    #[test]
    fn state_round_trips() {
        for state in [
            RequestState::Pending,
            RequestState::Approved,
            RequestState::Denied,
            RequestState::Expired,
            RequestState::Consumed,
        ] {
            assert_eq!(RequestState::parse(state.as_str()).unwrap(), state);
        }
        assert!(RequestState::parse("waiting").is_err());
        assert_eq!(max_uses_for(Mode::Single), 1);
        assert_eq!(max_uses_for(Mode::Reuse), 0);
    }
}
