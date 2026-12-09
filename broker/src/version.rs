#![allow(dead_code)]
//! 版本展示与基线来源。
//!
//! 新线版本从 `0.1.0` 起步，不再与 `rbw` 版本对齐；被参考的上游版本
//! 与业务基线分别在 [`crate::baseline`] 中声明。

use crate::baseline;

pub const DISPLAY_VERSION: &str = env!("CARGO_PKG_VERSION");
/// `--long-version`：clap 要求可静态求值。
pub const LONG_VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    "\nreference: https://github.com/doy/rbw v1.15.0 (baseline feat/broker-v0.1)"
);

pub fn display_version() -> &'static str {
    DISPLAY_VERSION
}

pub fn long_version() -> &'static str {
    LONG_VERSION
}

pub fn reference_line() -> String {
    format!(
        "{} {}",
        baseline::REFERENCE_PROJECT,
        baseline::REFERENCE_TAG
    )
}

pub fn baseline_line() -> String {
    format!(
        "{} (broker {}, schema {})",
        baseline::BASELINE_BRANCH,
        baseline::BASELINE_VERSION,
        baseline::BASELINE_SCHEMA
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_version_starts_new_line_at_zero() {
        assert_eq!(display_version(), "0.1.0");
    }

    #[test]
    fn long_version_mentions_reference_and_baseline() {
        let long = long_version();
        assert!(long.starts_with("0.1.0"));
        assert!(long.contains("v1.15.0"));
        assert!(long.contains(baseline::BASELINE_BRANCH));
    }

    #[test]
    fn reference_line_has_project_and_tag() {
        assert_eq!(reference_line(), "https://github.com/doy/rbw v1.15.0");
        assert!(baseline_line().contains("1.15.0.2"));
    }

    #[test]
    fn uid_display_matches_platform() {
        let uid = crate::transport::current_uid();
        assert_eq!(uid.is_some(), cfg!(unix));
    }
}
