#![allow(dead_code)]
//! 实现基线来源。
//!
//! 新实现线不依赖 `rbw`；但 broker 的形态参考了上游 `rbw` 的会话模型
//! （`rbw` + `rbw-agent` 两进程、Unix socket、`unlocked`/`get` 语义）。
//! 参考的源码版本在此集中声明，`doctor` 与测试都会校验。

/// 被参考的上游项目。
pub const REFERENCE_PROJECT: &str = "https://github.com/doy/rbw";

/// 被参考的上游 tag。
pub const REFERENCE_TAG: &str = "v1.15.0";

/// 被参考的上游版本号。
pub const REFERENCE_VERSION: &str = "1.15.0";

/// 仓库基线对应的上游提交；在 `docs/基线说明.md` 中复核。
pub const REFERENCE_COMMIT: &str = "见 broker/docs/基线说明.md §4 复核清单";

/// 业务基线：`feat/broker-v0.1` 上首个可运行的 broker 实现。
///
/// 只参考其行为与设计（schema、状态机、审计字段、CLI 形态），
/// 代码不复用；`feat/broker-v0.1` 分支保留为历史。
pub const BASELINE_BRANCH: &str = "feat/broker-v0.1";

/// 业务基线对应的 broker 版本。
pub const BASELINE_VERSION: &str = "1.15.0.2";

/// 业务基线对应的 crate 版本。
pub const BASELINE_CRATE_VERSION: &str = "1.15.0";

/// 业务基线对应的 SQLite schema 版本。
pub const BASELINE_SCHEMA: i64 = 1;

/// 参考源码的暂存位置（相对 `broker/`，不编译、不提交）。
pub const REFERENCE_DIR: &str = "rbw";

/// 具体参考点：`uuid` 优先于名称、`get --folder --field` 的参数顺序、
/// `unlocked` 的退出码语义均按该版本对齐；broker 不调用 `rbw`。
pub const REFERENCE_NOTES: &str = "会话模型与 get 参数形态参考该版本；broker 不调用 rbw";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reference_versions_are_consistent() {
        assert_eq!(REFERENCE_TAG.trim_start_matches('v'), REFERENCE_VERSION);
        assert!(
            BASELINE_VERSION.starts_with(BASELINE_CRATE_VERSION),
            "基线显示版本 {BASELINE_VERSION} 必须以 crate 版本 {BASELINE_CRATE_VERSION} 开头"
        );
        assert_eq!(BASELINE_SCHEMA, 1);
        assert!(BASELINE_BRANCH.contains("broker"));
        assert!(REFERENCE_PROJECT.starts_with("https://"));
    }
}
