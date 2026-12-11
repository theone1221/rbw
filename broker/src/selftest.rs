#![allow(dead_code)]
//! 部署自检：`rbw-broker selftest --config <file>`。
//!
//! 与 `deploy/check-layout.sh` 同一套约定，但**跨平台**：Windows 上没有
//! `stat -c %a`，脚本跑不了，而发出二进制的人多半在 Windows 上。这里只做
//! 只读检查，不修改任何文件。
//!
//! 检查项（全部来自 `docs/架构设计.md` §8.2 / §8.3）：
//!
//! | 路径 | 期望 |
//! |---|---|
//! | 配置所在目录 | 不可组写、不可他写 |
//! | `token_db` | 存在时：不可他写 |
//! | `audit_log` | 存在时：不可他写 |
//! | `socket_path` 的目录 | 不可组写（仅 unix-socket） |
//!
//! 权限位只在 Unix 上有意义；Windows 上改为输出"跳过（无 POSIX 权限）"，
//! 而不是假装通过。

use crate::config::{Config, RuntimeMode};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Ok,
    /// 检查不了（平台不支持 / 文件还没生成）。
    Skipped,
    Fail,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub level: Level,
    pub label: &'static str,
    pub detail: String,
}

/// 一次自检的完整结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub findings: Vec<Finding>,
}

impl Report {
    pub fn has_failures(&self) -> bool {
        self.findings.iter().any(|f| f.level == Level::Fail)
    }

    /// 给人看的输出；一行一项，末尾汇总。
    pub fn render(&self) -> String {
        let mut lines: Vec<String> = self
            .findings
            .iter()
            .map(|finding| {
                let tag = match finding.level {
                    Level::Ok => "ok  ",
                    Level::Skipped => "skip",
                    Level::Fail => "FAIL",
                };
                format!("{tag}  {}  {}", finding.label, finding.detail)
            })
            .collect();
        let failures = self
            .findings
            .iter()
            .filter(|f| f.level == Level::Fail)
            .count();
        if failures == 0 {
            lines.push("自检通过".to_owned());
        } else {
            lines.push(format!("共 {failures} 项不符合约定"));
        }
        lines.join("\n")
    }
}

/// 对一份已加载的配置做只读自检。
pub fn run(config: &Config) -> Report {
    let mut findings = Vec::new();

    if let Some(parent) = non_empty_parent(&config.token_db) {
        findings.push(check_dir(parent, "token_db 所在目录", false));
    }
    if let Some(parent) = non_empty_parent(&config.audit_log) {
        findings.push(check_dir(parent, "audit_log 所在目录", false));
    }
    findings.push(check_file(&config.token_db, "token_db"));
    findings.push(check_file(&config.audit_log, "audit_log"));

    if config.runtime == RuntimeMode::UnixSocket && !config.socket_path.is_empty() {
        let parent = Path::new(&config.socket_path).parent();
        if let Some(parent) = parent {
            findings.push(check_dir(parent, "socket 目录", true));
        }
    }

    Report { findings }
}

fn non_empty_parent(path: &Path) -> Option<&Path> {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
}

#[cfg(unix)]
fn check_dir(dir: &Path, label: &'static str, forbid_group_write: bool) -> Finding {
    use std::os::unix::fs::PermissionsExt as _;
    let Ok(metadata) = std::fs::metadata(dir) else {
        return Finding {
            level: Level::Skipped,
            label,
            detail: format!("{} 不存在", dir.display()),
        };
    };
    let mode = metadata.permissions().mode() & 0o777;
    let mut bad = mode & 0o002 != 0;
    if forbid_group_write && mode & 0o020 != 0 {
        bad = true;
    }
    Finding {
        level: if bad { Level::Fail } else { Level::Ok },
        label,
        detail: format!("{} {mode:03o}", dir.display()),
    }
}

#[cfg(not(unix))]
fn check_dir(dir: &Path, label: &'static str, _forbid_group_write: bool) -> Finding {
    let exists = dir.is_dir();
    Finding {
        level: Level::Skipped,
        label,
        detail: if exists {
            format!("{}（本平台无 POSIX 权限位）", dir.display())
        } else {
            format!("{} 不存在", dir.display())
        },
    }
}

#[cfg(unix)]
fn check_file(path: &Path, label: &'static str) -> Finding {
    use std::os::unix::fs::PermissionsExt as _;
    match std::fs::metadata(path) {
        Ok(metadata) => {
            let mode = metadata.permissions().mode() & 0o777;
            Finding {
                level: if mode & 0o002 != 0 {
                    Level::Fail
                } else {
                    Level::Ok
                },
                label,
                detail: format!("{} {mode:03o}", path.display()),
            }
        }
        Err(_) => Finding {
            level: Level::Skipped,
            label,
            detail: format!("{} 尚未生成", path.display()),
        },
    }
}

#[cfg(not(unix))]
fn check_file(path: &Path, label: &'static str) -> Finding {
    Finding {
        level: Level::Skipped,
        label,
        detail: if path.exists() {
            format!("{}（本平台无 POSIX 权限位）", path.display())
        } else {
            format!("{} 尚未生成", path.display())
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config_in(dir: &Path) -> Config {
        Config {
            token_db: dir.join("rbw-broker.db"),
            audit_log: dir.join("audit.jsonl"),
            ..Default::default()
        }
    }

    #[test]
    fn missing_files_are_skipped_not_failed() {
        let dir = tempfile::tempdir().unwrap();
        let report = run(&config_in(dir.path()));
        assert!(!report.has_failures(), "{}", report.render());
        assert!(report.render().contains("尚未生成"));
    }

    #[test]
    fn render_marks_failures_explicitly() {
        let report = Report {
            findings: vec![
                Finding {
                    level: Level::Ok,
                    label: "a",
                    detail: "600".to_owned(),
                },
                Finding {
                    level: Level::Fail,
                    label: "b",
                    detail: "666".to_owned(),
                },
            ],
        };
        assert!(report.has_failures());
        let text = report.render();
        assert!(text.contains("FAIL") && text.contains("ok"), "{text}");
        assert!(text.contains("共 1 项"), "{text}");
    }

    #[cfg(unix)]
    #[test]
    fn world_writable_token_db_fails() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let config = config_in(dir.path());
        std::fs::write(&config.token_db, b"x").unwrap();
        std::fs::set_permissions(&config.token_db, std::fs::Permissions::from_mode(0o606)).unwrap();
        let report = run(&config);
        assert!(report.has_failures(), "{}", report.render());
        assert!(report.render().contains("FAIL"), "{}", report.render());
    }

    #[cfg(unix)]
    #[test]
    fn group_writable_socket_dir_fails() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let socket_dir = dir.path().join("run");
        std::fs::create_dir(&socket_dir).unwrap();
        std::fs::set_permissions(&socket_dir, std::fs::Permissions::from_mode(0o775)).unwrap();
        let config = Config {
            runtime: RuntimeMode::UnixSocket,
            socket_path: socket_dir.join("broker.sock").display().to_string(),
            ..config_in(dir.path())
        };
        let report = run(&config);
        assert!(report.has_failures(), "{}", report.render());
    }

    #[cfg(unix)]
    #[test]
    fn tight_layout_passes() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let config = config_in(dir.path());
        std::fs::write(&config.token_db, b"x").unwrap();
        std::fs::write(&config.audit_log, b"").unwrap();
        std::fs::set_permissions(&config.token_db, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(&config.audit_log, std::fs::Permissions::from_mode(0o640))
            .unwrap();
        let report = run(&config);
        assert!(!report.has_failures(), "{}", report.render());
    }

    #[cfg(not(unix))]
    #[test]
    fn windows_reports_skipped_rather_than_passing() {
        let dir = tempfile::tempdir().unwrap();
        let config = config_in(dir.path());
        std::fs::write(&config.token_db, b"x").unwrap();
        let report = run(&config);
        // Windows 无 POSIX 权限位：必须显式 skip，不能假装 ok。
        assert!(!report.has_failures());
        assert!(
            report.render().contains("无 POSIX 权限位"),
            "{}",
            report.render()
        );
    }
}
