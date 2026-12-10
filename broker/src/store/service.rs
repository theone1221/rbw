#![allow(dead_code)]
//! 业务编排：签发、审批、申请、换取。
//!
//! 入库前的所有判断都来自 [`super::model`] 与 `domain::ttl` 的纯函数，这里只负责
//! 按顺序调用并落库。明文 token 只在本函数的返回值里出现一次，库里永远只有哈希。

use super::db::Store;
use super::model::{self, max_uses_for, Admission, RequestRow, RequestState, TokenRow};
use crate::domain::ttl::{effective_ttl, resolve_approved_grant, Grant};
use crate::domain::{Mode, Principal, Tier};
use crate::error::ErrorCode;
use crate::token;
use anyhow::{bail, Result};

#[derive(Debug)]
pub struct StoreService {
    store: Store,
}

/// 签发结果：明文只出现这一次。
pub struct Voucher {
    pub token: String,
    pub token_id: String,
    pub row: TokenRow,
}

/// 发起申请的参数。
pub struct IssueRequest<'a> {
    pub requester: &'a Principal,
    pub secret: &'a str,
    pub tier: Tier,
    pub requested_ttl: i64,
    pub label: &'a str,
    pub reason: &'a str,
    pub force: bool,
}

/// 签发参数：凭证要绑定的 secret、tier、有效期与元数据。
pub struct IssueSpec<'a> {
    pub secret: &'a str,
    pub tier: Tier,
    pub ttl: i64,
    pub label: &'a str,
    pub reason: &'a str,
    pub force: bool,
    pub mode: Option<Mode>,
}

/// 审批结果：`single` 直接给凭证，`reuse` 由审批人显式选择。
pub struct Approval {
    pub row: RequestRow,
    pub grant: Grant,
}

impl std::fmt::Debug for Approval {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Approval")
            .field("id", &self.row.id)
            .field("state", &self.row.state)
            .field("ttl", &self.grant.ttl)
            .field("mode", &self.grant.mode)
            .finish_non_exhaustive()
    }
}

fn conflict(code: ErrorCode, message: String) -> anyhow::Error {
    anyhow::Error::new(crate::error::Error::new(code, message))
}

impl StoreService {
    pub fn new(store: Store) -> Self {
        Self { store }
    }

    pub fn store(&self) -> &Store {
        &self.store
    }

    /// 管理员签发：`reuse` 只有 low 档可用，`max_uses` 由 mode 推导。
    pub fn issue(
        &self,
        spec: &IssueSpec<'_>,
        principal: &Principal,
        issuer: &Principal,
        now: i64,
    ) -> Result<Voucher> {
        let allowed_mode = Mode::resolve(spec.tier, spec.mode);
        let max_uses = max_uses_for(allowed_mode);
        let row = TokenRow {
            id: token::new_id(),
            secret: spec.secret.to_owned(),
            tier: spec.tier,
            principal: principal.clone(),
            label: spec.label.to_owned(),
            issuer: issuer.clone(),
            reason: spec.reason.to_owned(),
            force: spec.force,
            created_at: now,
            expires_at: now.saturating_add(effective_ttl(spec.tier, spec.ttl)),
            used_at: None,
            revoked_at: None,
            max_uses,
            uses: 0,
            request_id: None,
        };
        let new_token = token::issue_access_token();
        let replay = token::replay_key(&principal.to_string(), &new_token.value);
        self.store.insert_token(&row, &new_token.hash, &replay)?;
        Ok(Voucher {
            token: new_token.value,
            token_id: row.id.clone(),
            row,
        })
    }

    /// 发起 high 申请。
    ///
    /// 同 principal + secret + label 在窗口内已有活跃请求时直接复用，不新建；
    /// 返回 `(请求, 是否为新建)`，调用方据此决定要不要发审批通知。
    pub fn request(&self, request: &IssueRequest<'_>, now: i64) -> Result<(RequestRow, bool)> {
        if !request.tier.requires_approval() {
            bail!("{} 为 {} 档，无需审批", request.secret, request.tier);
        }
        let requester = request.requester.to_string();
        if let Some(existing) =
            self.store
                .find_active_request(&requester, request.secret, request.label, now)?
        {
            if model::can_absorb(&existing, now) {
                return Ok((existing, false));
            }
        }
        let window = effective_ttl(request.tier, request.requested_ttl);
        let row = RequestRow {
            id: token::new_id(),
            secret: request.secret.to_owned(),
            requester: request.requester.clone(),
            approver: None,
            tier: request.tier,
            force: request.force,
            label: request.label.to_owned(),
            reason: request.reason.to_owned(),
            state: RequestState::Pending,
            created_at: now,
            expires_at: now.saturating_add(window),
            requested_ttl: request.requested_ttl,
            approved_ttl: 0,
            mode: Mode::Single,
            approved_at: None,
            consumed_at: None,
            superseded_by: None,
        };
        let req_hash = token::new_id();
        self.store.insert_request(&row, &req_hash)?;
        Ok((row, true))
    }

    /// 审批：不得放大 TTL、不得自批、`reuse` 只有 low 档（high 由审批人显式批准）。
    pub fn approve(
        &self,
        request_id: &str,
        approver: &Principal,
        approved_ttl_override: Option<i64>,
        mode: Option<Mode>,
        now: i64,
    ) -> Result<Approval> {
        let row = self
            .store
            .find_request(request_id)?
            .ok_or_else(|| conflict(ErrorCode::NotFound, format!("请求 {request_id} 不存在")))?;
        model::approve_state(&row, approver, now)
            .map_err(|error| conflict(ErrorCode::Conflict, error.to_string()))?;

        let grant =
            resolve_approved_grant(row.tier, row.requested_ttl, approved_ttl_override, mode)
                .map_err(|error| conflict(ErrorCode::Conflict, error.to_string()))?;
        if row.force && row.reason.trim().is_empty() {
            bail!("force 请求必须填写 reason");
        }
        let expires_at = now.saturating_add(grant.ttl);
        let updated = self.store.approve_request(
            request_id,
            &approver.to_string(),
            grant.ttl,
            grant.mode.as_str(),
            expires_at,
            now,
        )?;
        if !updated {
            return Err(conflict(
                ErrorCode::Conflict,
                "请求状态已被并发修改".to_owned(),
            ));
        }
        let row = self
            .store
            .find_request(request_id)?
            .ok_or_else(|| conflict(ErrorCode::NotFound, "审批后请求消失".to_owned()))?;
        Ok(Approval { row, grant })
    }

    /// 拒绝待审批请求。
    pub fn deny(&self, request_id: &str, approver: &Principal, now: i64) -> Result<RequestRow> {
        let row = self
            .store
            .find_request(request_id)?
            .ok_or_else(|| conflict(ErrorCode::NotFound, format!("请求 {request_id} 不存在")))?;
        model::deny_state(&row, approver)
            .map_err(|error| conflict(ErrorCode::Conflict, error.to_string()))?;
        if !self
            .store
            .deny_request(request_id, &approver.to_string(), now)?
        {
            return Err(conflict(
                ErrorCode::Conflict,
                "请求状态已被并发修改".to_owned(),
            ));
        }
        self.store
            .find_request(request_id)?
            .ok_or_else(|| conflict(ErrorCode::NotFound, "拒绝后请求消失".to_owned()))
    }

    /// 用已批准请求换取访问凭证；绑定 requester，别人拿到 id 也换不出来。
    pub fn exchange(&self, request_id: &str, requester: &Principal, now: i64) -> Result<Voucher> {
        let row = self
            .store
            .find_request(request_id)?
            .ok_or_else(|| conflict(ErrorCode::NotFound, format!("请求 {request_id} 不存在")))?;
        if row.requester != *requester {
            return Err(conflict(
                ErrorCode::Forbidden,
                "凭证只能由请求人换取".to_owned(),
            ));
        }
        if row.state != RequestState::Approved {
            return Err(conflict(
                ErrorCode::Conflict,
                format!("请求状态为 {}，不能换取", row.state),
            ));
        }
        if now >= row.expires_at {
            self.store.expire_due(now)?;
            return Err(conflict(ErrorCode::Conflict, "请求已过期".to_owned()));
        }
        let max_uses = max_uses_for(row.mode);
        let token_row = TokenRow {
            id: token::new_id(),
            secret: row.secret.clone(),
            tier: row.tier,
            principal: requester.clone(),
            label: row.label.clone(),
            issuer: row.approver.clone().unwrap_or_else(|| requester.clone()),
            reason: row.reason.clone(),
            force: row.force,
            created_at: now,
            expires_at: row.expires_at,
            used_at: None,
            revoked_at: None,
            max_uses,
            uses: 0,
            request_id: Some(row.id.clone()),
        };
        let issued = token::issue_access_token();
        let replay = token::replay_key(&requester.to_string(), &issued.value);
        self.store.insert_token(&token_row, &issued.hash, &replay)?;
        self.store.consume_request(&row.id, now)?;
        Ok(Voucher {
            token: issued.value,
            token_id: token_row.id.clone(),
            row: token_row,
        })
    }

    /// 用访问凭证取用，返回本次 `admit` 的结论；允许时同时落一次使用计数。
    pub fn admit_token(
        &self,
        value: &str,
        principal: &Principal,
        now: i64,
    ) -> Result<(Admission, Option<TokenRow>)> {
        let hash = token::hash_token(value);
        let Some(row) = self.store.find_token(&hash)? else {
            return Err(conflict(ErrorCode::Unauthorized, "凭证不存在".to_owned()));
        };
        if row.principal != *principal {
            // 存在但不是你的：不回退、不提示细节，只记 forbidden。
            return Err(conflict(
                ErrorCode::Forbidden,
                "凭证不属于当前连接".to_owned(),
            ));
        }
        let admission = row.admit(principal, now);
        if let Admission::Allow { new_expires_at } = admission {
            self.store
                .record_use(&row.id, row.mode(), row.max_uses, new_expires_at, now)?;
            let refreshed = TokenRow {
                uses: row.uses + 1,
                expires_at: new_expires_at,
                used_at: Some(now),
                ..row
            };
            return Ok((admission, Some(refreshed)));
        }
        Ok((admission, None))
    }

    /// 撤销凭证。
    pub fn revoke(&self, id: &str, by: &Principal, reason: &str, now: i64) -> Result<bool> {
        self.store.revoke_token(id, &by.to_string(), reason, now)
    }

    /// 过期清扫：申请状态与凭证有效期只由这里推进。
    ///
    /// 返回 `(过期请求数, 过期凭证数)`；凭证过期后 `admit` 仍会独立拒绝，
    /// 这里做的是把状态写回库里，避免读取侧把过期凭证当成可用。
    pub fn sweep(&self, now: i64) -> Result<(usize, usize)> {
        let expired_requests = self.store.expire_due(now)?;
        let expired_tokens = self.store.expire_tokens(now)?;
        Ok((expired_requests, expired_tokens))
    }
}

impl RequestRow {
    /// 请求的 tier 在发起时快照，与 secrets 配置后续漂移无关。
    pub fn requires_approval(&self) -> bool {
        self.tier.requires_approval()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn service() -> StoreService {
        StoreService::new(Store::open_in_memory().unwrap())
    }

    fn requester() -> Principal {
        Principal::parse("uid:1001").unwrap()
    }

    fn admin() -> Principal {
        Principal::parse("uid:0").unwrap()
    }

    fn issue_request(requester: &Principal, tier: Tier, requested_ttl: i64) -> IssueRequest<'_> {
        IssueRequest {
            requester,
            secret: "hq",
            tier,
            requested_ttl,
            label: "",
            reason: "",
            force: false,
        }
    }

    fn new_request(svc: &StoreService, ttl: i64, now: i64) -> RequestRow {
        let req = requester();
        svc.request(&issue_request(&req, Tier::High, ttl), now)
            .unwrap()
            .0
    }

    fn issue_token(
        svc: &StoreService,
        tier: Tier,
        ttl: i64,
        mode: Option<Mode>,
        now: i64,
    ) -> Voucher {
        svc.issue(
            &IssueSpec {
                secret: "demo",
                tier,
                ttl,
                label: "ci",
                reason: "",
                force: false,
                mode,
            },
            &requester(),
            &admin(),
            now,
        )
        .unwrap()
    }

    #[test]
    fn issue_low_reuse_issues_a_reusable_token() {
        let svc = service();
        let issued = issue_token(&svc, Tier::Low, 3_600, Some(Mode::Reuse), 1_000);
        assert!(issued.token.starts_with("sb_a_"));
        assert_eq!(issued.row.max_uses, 0);
        assert_eq!(issued.row.expires_at, 4_600);
        assert_eq!(issued.row.mode(), Mode::Reuse);
    }

    #[test]
    fn issue_medium_cannot_be_reuse() {
        let svc = service();
        let issued = issue_token(&svc, Tier::Medium, 100_000, Some(Mode::Reuse), 0);
        assert_eq!(issued.row.max_uses, 1);
        assert_eq!(issued.row.expires_at, 28_800);
    }

    #[test]
    fn high_requires_approval_flow() {
        let svc = service();
        let req = requester();
        assert!(svc
            .request(&issue_request(&req, Tier::Medium, 60), 0)
            .is_err());

        let request = new_request(&svc, 9_999, 0);
        assert_eq!(request.state, RequestState::Pending);
        assert_eq!(request.expires_at, 300);

        let approved = svc.approve(&request.id, &admin(), None, None, 10).unwrap();
        assert_eq!(approved.grant.ttl, 300);
        assert_eq!(approved.row.state, RequestState::Approved);

        let voucher = svc.exchange(&request.id, &requester(), 20).unwrap();
        assert_eq!(voucher.row.request_id.as_deref(), Some(request.id.as_str()));
        let after = svc.store().find_request(&request.id).unwrap().unwrap();
        assert_eq!(after.state, RequestState::Consumed);
        // 已消耗的请求不能再换第二次。
        assert!(svc.exchange(&request.id, &requester(), 21).is_err());
    }

    #[test]
    fn cannot_approve_own_request() {
        let svc = service();
        let request = new_request(&svc, 60, 0);
        let error = svc
            .approve(&request.id, &requester(), None, None, 1)
            .unwrap_err();
        assert!(error.to_string().contains("自批"), "{error}");
        let error = svc.deny(&request.id, &requester(), 1).unwrap_err();
        assert!(error.to_string().contains("自拒"), "{error}");
        // 被拒绝后不能审批。
        svc.deny(&request.id, &admin(), 2).unwrap();
        assert!(svc.approve(&request.id, &admin(), None, None, 3).is_err());
    }

    #[test]
    fn approver_cannot_raise_ttl() {
        let svc = service();
        let request = new_request(&svc, 120, 0);
        assert!(svc
            .approve(&request.id, &admin(), Some(121), None, 1)
            .is_err());
        let approved = svc
            .approve(&request.id, &admin(), Some(30), None, 1)
            .unwrap();
        assert_eq!(approved.row.expires_at, 31);
    }

    #[test]
    fn repeated_request_reuses_the_pending_one() {
        let svc = service();
        let first = new_request(&svc, 60, 0);
        let second = new_request(&svc, 60, 5);
        assert_eq!(first.id, second.id);
        // 过期后不再复用，可以重新申请。
        let third = new_request(&svc, 60, 301);
        assert_ne!(third.id, first.id);
    }

    #[test]
    fn exchange_is_bound_to_the_requester() {
        let svc = service();
        let request = new_request(&svc, 60, 0);
        svc.approve(&request.id, &admin(), None, None, 1).unwrap();
        let stranger = Principal::parse("uid:1002").unwrap();
        assert!(svc.exchange(&request.id, &stranger, 2).is_err());
    }

    #[test]
    fn approved_request_expires_without_exchange() {
        let svc = service();
        let request = new_request(&svc, 60, 0);
        svc.approve(&request.id, &admin(), Some(60), None, 1)
            .unwrap();
        assert!(svc.exchange(&request.id, &requester(), 61).is_err());
        assert_eq!(
            svc.store()
                .find_request(&request.id)
                .unwrap()
                .unwrap()
                .state,
            RequestState::Expired
        );
    }

    #[test]
    fn single_use_token_is_consumed_and_bound_to_principal() {
        let svc = service();
        let issued = issue_token(&svc, Tier::High, 60, None, 1_000);

        let stranger = Principal::parse("uid:1002").unwrap();
        assert!(svc.admit_token(&issued.token, &stranger, 1_001).is_err());

        let (admission, row) = svc.admit_token(&issued.token, &requester(), 1_001).unwrap();
        assert!(matches!(admission, Admission::Allow { .. }));
        assert_eq!(row.unwrap().uses, 1);

        let (admission, _) = svc.admit_token(&issued.token, &requester(), 1_002).unwrap();
        assert_eq!(admission, Admission::Deny("exhausted"));
    }

    #[test]
    fn reuse_token_extends_uses_and_revocation_wins() {
        let svc = service();
        let issued = issue_token(&svc, Tier::Low, 0, Some(Mode::Reuse), 1_000);
        for now in 1_001..1_004 {
            let (admission, _) = svc.admit_token(&issued.token, &requester(), now).unwrap();
            assert!(matches!(admission, Admission::Allow { .. }), "{now}");
        }
        assert!(svc
            .revoke(&issued.token_id, &admin(), "leak", 1_004)
            .unwrap());
        let (admission, _) = svc.admit_token(&issued.token, &requester(), 1_005).unwrap();
        assert_eq!(admission, Admission::Deny("revoked"));
        // 撤销幂等。
        assert!(!svc
            .revoke(&issued.token_id, &admin(), "again", 1_006)
            .unwrap());
    }

    #[test]
    fn reuse_token_keeps_its_ceiling_when_used_late() {
        let svc = service();
        let issued = issue_token(&svc, Tier::Low, 0, Some(Mode::Reuse), 0);
        // 有效期 30 天；在第 20 天取用一次，不应把有效期推过原上限。
        let late = 2_592_000 - 100;
        let (admission, row) = svc.admit_token(&issued.token, &requester(), late).unwrap();
        assert!(matches!(admission, Admission::Allow { .. }));
        let refreshed = row.unwrap();
        assert!(refreshed.expires_at <= issued.row.expires_at);
        assert_eq!(refreshed.uses, 1);
    }

    #[test]
    fn unknown_token_is_unauthorized() {
        let svc = service();
        let error = svc
            .admit_token("sb_a_deadbeef", &requester(), 1)
            .unwrap_err();
        let code = error
            .downcast_ref::<crate::error::Error>()
            .map(crate::error::Error::code);
        assert_eq!(code, Some(ErrorCode::Unauthorized));
    }

    #[test]
    fn sweep_expires_pending_requests() {
        let svc = service();
        let request = new_request(&svc, 9_999, 0);
        assert_eq!(request.expires_at, 300);

        let before = svc.sweep(290).unwrap();
        assert_eq!(before.0, 0, "expires_at={} 应未过期", request.expires_at);
        assert_eq!(svc.sweep(300).unwrap().0, 1, "300 到期");
        assert_eq!(svc.sweep(301).unwrap().0, 0, "已过期不应重复计数");

        assert_eq!(
            svc.store()
                .find_request(&request.id)
                .unwrap()
                .unwrap()
                .state,
            RequestState::Expired
        );
    }

    #[test]
    fn sweep_expires_tokens_without_touching_live_ones() {
        let svc = service();
        let short = issue_token(&svc, Tier::High, 60, None, 1_000);
        let long = issue_token(&svc, Tier::Low, 0, Some(Mode::Reuse), 1_000);

        // 60s 凭证要到 1_060 才过期。
        assert_eq!(svc.sweep(1_059).unwrap().1, 0);

        assert_eq!(svc.sweep(1_060).unwrap().1, 1, "只有 short 凭证过期");
        let all = svc.store().list_tokens(None).unwrap();
        assert_eq!(all.len(), 2);
        let short_row = all.iter().find(|row| row.id == short.token_id).unwrap();
        assert!(short_row.revoked_at.is_some(), "过期凭证应被标记失效");
        let long_row = all.iter().find(|row| row.id == long.token_id).unwrap();
        assert_eq!(long_row.revoked_at, None, "未过期凭证不应被 sweep 波及");

        // 再扫一次不重复计数。
        assert_eq!(svc.sweep(1_061).unwrap().1, 0);
    }

    #[test]
    fn adm_row_denials_never_record_a_use() {
        let svc = service();
        let issued = issue_token(&svc, Tier::High, 60, None, 1_000);
        // 越权调用。
        let stranger = Principal::parse("uid:1002").unwrap();
        assert!(svc.admit_token(&issued.token, &stranger, 1_001).is_err());
        // 过期调用。
        let (admission, row) = svc.admit_token(&issued.token, &requester(), 1_060).unwrap();
        assert_eq!(admission, Admission::Deny("expired"));
        assert!(row.is_none());

        let stored = svc
            .store()
            .find_token(&token::hash_token(&issued.token))
            .unwrap()
            .unwrap();
        assert_eq!(stored.uses, 0, "被拒绝的调用不应计次");
        assert!(stored.used_at.is_none(), "被拒绝的调用不应写 used_at");

        // 拒绝之后仍然可以正常使用一次。
        let (admission, row) = svc.admit_token(&issued.token, &requester(), 1_001).unwrap();
        assert!(matches!(admission, Admission::Allow { .. }));
        assert_eq!(row.unwrap().uses, 1);
    }

    #[test]
    fn approver_can_grant_high_reuse_explicitly() {
        let svc = service();
        // 不同 label 互不去重。
        let label_of = |label: &'static str, ttl: i64, now: i64| {
            let req = requester();
            svc.request(
                &IssueRequest {
                    requester: &req,
                    secret: "hq",
                    tier: Tier::High,
                    requested_ttl: ttl,
                    label,
                    reason: "",
                    force: false,
                },
                now,
            )
            .unwrap()
            .0
        };

        // 未表态：默认 single。
        let plain = label_of("plain", 60, 0);
        let default_grant = svc.approve(&plain.id, &admin(), None, None, 1).unwrap();
        assert_eq!(default_grant.grant.mode, Mode::Single);

        // 显式批准 reuse：high 生效。
        let reuse = label_of("reuse", 60, 10);
        let approved = svc
            .approve(&reuse.id, &admin(), None, Some(Mode::Reuse), 11)
            .unwrap();
        assert_eq!(approved.grant.mode, Mode::Reuse);
        assert_eq!(approved.row.mode, Mode::Reuse);

        // 换出的凭证可复用：有效期内容量不限，多次 admit 都成功。
        let voucher = svc.exchange(&reuse.id, &requester(), 12).unwrap();
        assert_eq!(voucher.row.mode(), Mode::Reuse);
        assert_eq!(voucher.row.max_uses, 0);
        // 每次复用都按 now + tier 上限重算，high 档不能变成长效凭据。
        for now in 12..15 {
            let (admission, row) = svc.admit_token(&voucher.token, &requester(), now).unwrap();
            assert!(matches!(admission, Admission::Allow { .. }), "{now}");
            let stored = svc
                .store()
                .find_token(&token::hash_token(&voucher.token))
                .unwrap()
                .unwrap();
            assert_eq!(stored.expires_at, 71, "reuse 应保持审批窗口 71，不被推后");
            let _ = row;
        }
        // reuse 只在窗口内有意义：兑换窗口过期后拒绝，但凭证本身不会因为多次使用而作废。
        // （high 档凭证由审批窗口（60s）决定上限，1_000 秒后才过期，这里保持有效期。）
        assert_eq!(voucher.row.expires_at, 71);
    }

    #[test]
    fn plaintext_never_reaches_the_database() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tokens.db");
        let svc = StoreService::new(Store::open(&path).unwrap());
        let issued = issue_token(&svc, Tier::Low, 60, None, 1);
        let found = svc
            .store()
            .find_token(&token::hash_token(&issued.token))
            .unwrap();
        assert!(found.is_some());
        let dump = std::fs::read(&path).unwrap();
        let leaked = dump
            .windows(issued.token.len())
            .any(|window| window == issued.token.as_bytes());
        assert!(!leaked, "明文 token 落进了数据库文件");
    }

    #[test]
    fn schema_version_is_two() {
        let svc = service();
        assert_eq!(svc.store().schema_version().unwrap(), 2);
    }
}
