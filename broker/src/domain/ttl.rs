#![allow(dead_code)]
//! 有效期模型（M3 S0）。
//!
//! 两条 TTL 各自独立：
//! - `requested_ttl`：调用方自述的期望值，只进审计与审批参考，不参与授权；
//! - `approved_ttl`：审批决定的有效期，参与授权，必须 ≤ `min(requested_ttl, tier_max)`。
//!
//! 因此"报大 TTL 无收益"：超出 tier 上限的部分一律被截断。

use super::tier::{Mode, Tier};
use anyhow::{bail, Result};

/// 审批默认值：high 档审批后最多 300s。
pub const DEFAULT_APPROVED_TTL: i64 = 300;

pub fn clamp_ttl(requested: i64, max_ttl: i64) -> i64 {
    if requested <= 0 {
        return max_ttl;
    }
    requested.min(max_ttl)
}

/// 单次取用凭证的有效期：`requested_ttl` 截断到 tier 上限，0/负数取满额。
pub fn effective_ttl(tier: Tier, requested_ttl: i64) -> i64 {
    clamp_ttl(requested_ttl, tier.max_ttl())
}

/// 审批后的有效期。
///
/// - 未给 `approved_ttl` 时取 `min(DEFAULT_APPROVED_TTL, requested_ttl, tier_max)`；
/// - 给出时必须 `> 0` 且 `≤ min(requested_ttl, tier_max)`，否则报错（审批人不得放大）。
pub fn approved_ttl(tier: Tier, requested_ttl: i64, approved: Option<i64>) -> Result<i64> {
    let ceiling = clamp_ttl(requested_ttl, tier.max_ttl());
    match approved {
        None => Ok(ceiling.clamp(1, DEFAULT_APPROVED_TTL)),
        Some(value) if value <= 0 => bail!("approved_ttl 必须为正数"),
        Some(value) if value > ceiling => bail!(
            "approved_ttl {value} 超过上限 {ceiling}（min(requested_ttl, {} 档上限 {})）",
            tier.as_str(),
            tier.max_ttl()
        ),
        Some(value) => Ok(value),
    }
}

/// `reuse` 兑现时，沿用剩余授权与 tier 上限中的较小者。
pub fn reuse_expiry(approved_expires_at: i64, now: i64, tier: Tier) -> i64 {
    approved_expires_at.min(now.saturating_add(tier.max_ttl()))
}

/// 一次取用决策：授权只看 `approved_ttl`，`mode` 由 tier 收口。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Grant {
    pub ttl: i64,
    pub mode: Mode,
}

pub fn resolve_grant(
    tier: Tier,
    requested_ttl: i64,
    approved: Option<i64>,
    requested_mode: Option<Mode>,
) -> Result<Grant> {
    let ttl = approved_ttl(tier, requested_ttl, approved)?;
    Ok(Grant {
        ttl,
        mode: Mode::resolve(tier, requested_mode),
    })
}

/// 审批人显式决定的 grant：`mode` 走 [`Mode::approve`]，high 档也能批准 `reuse`。
pub fn resolve_approved_grant(
    tier: Tier,
    requested_ttl: i64,
    approved: Option<i64>,
    requested_mode: Option<Mode>,
) -> Result<Grant> {
    let ttl = approved_ttl(tier, requested_ttl, approved)?;
    Ok(Grant {
        ttl,
        mode: Mode::approve(tier, requested_mode),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clamps_to_tier_ceiling() {
        assert_eq!(clamp_ttl(0, 300), 300);
        assert_eq!(clamp_ttl(-5, 300), 300);
        assert_eq!(clamp_ttl(60, 300), 60);
        assert_eq!(clamp_ttl(9_999, 300), 300);
    }

    #[test]
    fn effective_ttl_never_exceeds_tier() {
        assert_eq!(effective_ttl(Tier::High, 7_200), 300);
        assert_eq!(effective_ttl(Tier::Medium, 60), 60);
        assert_eq!(effective_ttl(Tier::Low, 0), 2_592_000);
    }

    #[test]
    fn default_approval_is_capped_at_300s() {
        assert_eq!(approved_ttl(Tier::High, 10_000, None).unwrap(), 300);
        assert_eq!(approved_ttl(Tier::High, 120, None).unwrap(), 120);
        assert_eq!(approved_ttl(Tier::High, 0, None).unwrap(), 300);
        assert_eq!(approved_ttl(Tier::Medium, 3, None).unwrap(), 3);
    }

    #[test]
    fn approver_cannot_raise_ttl() {
        assert_eq!(approved_ttl(Tier::High, 120, Some(60)).unwrap(), 60);
        assert!(approved_ttl(Tier::High, 120, Some(121)).is_err());
        assert!(approved_ttl(Tier::High, 10_000, Some(301)).is_err());
        assert!(approved_ttl(Tier::High, 120, Some(0)).is_err());
        assert!(approved_ttl(Tier::High, 120, Some(-1)).is_err());
    }

    #[test]
    fn reuse_expiry_takes_the_earlier_bound() {
        assert_eq!(reuse_expiry(500, 100, Tier::Low), 500);
        assert_eq!(reuse_expiry(9_000_000, 100, Tier::Low), 2_592_100);
    }

    #[test]
    fn grant_folds_mode_by_tier() {
        let grant = resolve_grant(Tier::Medium, 3_600, None, Some(Mode::Reuse)).unwrap();
        assert_eq!(grant.ttl, 300);
        assert_eq!(grant.mode, Mode::Single);

        let grant = resolve_grant(Tier::Low, 3_600, None, Some(Mode::Reuse)).unwrap();
        assert_eq!(grant.mode, Mode::Reuse);

        assert!(resolve_grant(Tier::High, 60, Some(600), None).is_err());
    }

    #[test]
    fn approved_grant_allows_high_reuse() {
        let grant = resolve_approved_grant(Tier::High, 60, None, Some(Mode::Reuse)).unwrap();
        assert_eq!(grant.ttl, 60);
        assert_eq!(grant.mode, Mode::Reuse);

        // 未显式批准时仍是 single。
        let grant = resolve_approved_grant(Tier::High, 60, None, None).unwrap();
        assert_eq!(grant.mode, Mode::Single);

        // medium 没有审批环节，reuse 不成立。
        let grant = resolve_approved_grant(Tier::Medium, 60, None, Some(Mode::Reuse)).unwrap();
        assert_eq!(grant.mode, Mode::Single);
    }
}
