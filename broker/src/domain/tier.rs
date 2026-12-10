#![allow(dead_code)]
use anyhow::{bail, Result};
use std::fmt;

/// 密钥分级。决定是否需要审批、是否可复用、最长有效期。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Tier {
    High,
    Medium,
    Low,
}

impl Tier {
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "high" => Ok(Self::High),
            "medium" => Ok(Self::Medium),
            "low" => Ok(Self::Low),
            other => bail!("未知 tier {other}；expected high/medium/low"),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }

    /// high 必须 request → approve。
    pub fn requires_approval(self) -> bool {
        self == Self::High
    }

    /// low 是唯一允许 `reuse` 的档位。
    pub fn allows_reuse(self) -> bool {
        self == Self::Low
    }

    /// 最长有效期（秒）。
    pub fn max_ttl(self) -> i64 {
        match self {
            Self::High => 300,
            Self::Medium => 28_800,
            Self::Low => 2_592_000,
        }
    }
}

impl fmt::Display for Tier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 取用凭证的兑现方式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// 一次即失效。
    Single,
    /// 有效期内可重复取用。
    Reuse,
}

impl Mode {
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "single" => Ok(Self::Single),
            "reuse" => Ok(Self::Reuse),
            other => bail!("未知 mode {other}；expected single/reuse"),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Single => "single",
            Self::Reuse => "reuse",
        }
    }

    /// 系统收口：未显式要求时一律 `single`。
    ///
    /// 这里是**系统缺省**语义，不是审批决策：medium 没有审批人，`reuse` 永远不成立；
    /// high 由审批人显式批准，走 [`Mode::approve`]，不经过本函数。
    pub fn resolve(tier: Tier, requested: Option<Mode>) -> Self {
        match requested {
            Some(Self::Reuse) if tier.allows_reuse() => Self::Reuse,
            _ => Self::Single,
        }
    }

    /// 审批人的显式决定：high / low 都允许 `reuse`，medium 没有审批环节，恒为 `single`。
    ///
    /// 调用方必须在**显式**传入 `Some(Reuse)` 时才走这里；缺省仍走 [`Mode::resolve`]，
    /// 避免"没表态"被当成"批准复用"。
    pub fn approve(tier: Tier, requested: Option<Mode>) -> Self {
        match requested {
            Some(Self::Reuse) if tier != Tier::Medium => Self::Reuse,
            _ => Self::Single,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_tiers_and_round_trips() {
        for tier in [Tier::High, Tier::Medium, Tier::Low] {
            assert_eq!(Tier::parse(tier.as_str()).unwrap(), tier);
            assert_eq!(tier.to_string(), tier.as_str());
        }
        assert!(Tier::parse("weird").is_err());
        assert!(Tier::parse("High").is_err());
        assert!(Tier::parse("").is_err());
    }

    #[test]
    fn tier_policy_table() {
        assert!(Tier::High.requires_approval());
        assert!(!Tier::Medium.requires_approval());
        assert!(!Tier::Low.requires_approval());
        assert!(Tier::Low.allows_reuse());
        assert!(!Tier::Medium.allows_reuse());
        assert_eq!(Tier::High.max_ttl(), 300);
        assert_eq!(Tier::Medium.max_ttl(), 28_800);
        assert_eq!(Tier::Low.max_ttl(), 2_592_000);
    }

    #[test]
    fn parses_modes() {
        for mode in [Mode::Single, Mode::Reuse] {
            assert_eq!(Mode::parse(mode.as_str()).unwrap(), mode);
        }
        assert!(Mode::parse("forever").is_err());
    }

    #[test]
    fn reuse_only_for_low() {
        assert_eq!(Mode::resolve(Tier::Low, Some(Mode::Reuse)), Mode::Reuse);
        assert_eq!(Mode::resolve(Tier::Medium, Some(Mode::Reuse)), Mode::Single);
        assert_eq!(Mode::resolve(Tier::High, Some(Mode::Reuse)), Mode::Single);
        assert_eq!(Mode::resolve(Tier::Low, Some(Mode::Single)), Mode::Single);
        assert_eq!(Mode::resolve(Tier::Low, None), Mode::Single);
    }

    #[test]
    fn approver_may_grant_reuse_to_high_but_not_medium() {
        assert_eq!(Mode::approve(Tier::High, Some(Mode::Reuse)), Mode::Reuse);
        assert_eq!(Mode::approve(Tier::Low, Some(Mode::Reuse)), Mode::Reuse);
        assert_eq!(Mode::approve(Tier::Medium, Some(Mode::Reuse)), Mode::Single);
        // 未显式表态时仍然 single：缺省不等于批准复用。
        assert_eq!(Mode::approve(Tier::High, None), Mode::Single);
        assert_eq!(Mode::approve(Tier::High, Some(Mode::Single)), Mode::Single);
    }
}
