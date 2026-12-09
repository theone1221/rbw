//! JSONL 审计。任何路径都不得写入 secret 值。

use anyhow::{Context, Result};
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |delta| {
            i64::try_from(delta.as_secs()).unwrap_or(i64::MAX)
        })
}

/// 出现在审计里的字段名再出现也一律丢弃。
const FORBIDDEN_KEYS: &[&str] = &["value", "secret_value", "payload", "password", "token"];

pub struct AuditSink {
    path: PathBuf,
    lock: Mutex<()>,
}

impl std::fmt::Debug for AuditSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditSink")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl AuditSink {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            lock: Mutex::new(()),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// 写入一行审计。`fields` 里的禁止字段会被静默丢弃。
    pub fn emit(&self, event: &str, fields: Value) -> Result<()> {
        let mut record = match redact(fields) {
            Value::Object(map) => map,
            _ => Map::new(),
        };
        record.insert("ts".to_owned(), json!(now()));
        record.insert("event".to_owned(), json!(event));

        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("创建审计目录失败: {}", parent.display()))?;
            }
        }

        let line = serde_json::to_string(&Value::Object(record))?;
        let _guard = self
            .lock
            .lock()
            .map_err(|_| anyhow::anyhow!("审计锁已中毒"))?;
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .with_context(|| format!("打开审计文件失败: {}", self.path.display()))?;
        writeln!(file, "{line}")?;
        file.sync_data()?;
        Ok(())
    }
}

fn redact(value: Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .filter(|(key, _)| !FORBIDDEN_KEYS.contains(&key.as_str()))
                .map(|(key, value)| (key, redact(value)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.into_iter().map(redact).collect()),
        other => other,
    }
}

/// 从现有审计文件里收集已经出现过的 secret 逻辑名，供后续业务命令使用。
#[allow(dead_code)]
pub fn secret_names_in(path: &Path) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let Ok(text) = std::fs::read_to_string(path) else {
        return names;
    };
    for line in text.lines() {
        let Ok(value) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if let Some(secret) = value.get("secret").and_then(Value::as_str) {
            names.insert(secret.to_owned());
        }
    }
    names
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appends_jsonl_records() {
        let dir = tempfile::tempdir().unwrap();
        let sink = AuditSink::new(dir.path().join("nested/audit.jsonl"));
        sink.emit("issue", json!({"secret": "demo", "principal": "uid:1"}))
            .unwrap();
        sink.emit("revoke", json!({"token_id": "abc"})).unwrap();

        let lines: Vec<Value> = std::fs::read_to_string(sink.path())
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["event"], "issue");
        assert_eq!(lines[0]["secret"], "demo");
        assert_eq!(lines[1]["event"], "revoke");
        assert!(lines[0]["ts"].as_i64().unwrap() > 0);
    }

    #[test]
    fn drops_forbidden_keys_recursively() {
        let dir = tempfile::tempdir().unwrap();
        let sink = AuditSink::new(dir.path().join("audit.jsonl"));
        sink.emit(
            "fetch",
            json!({
                "secret": "demo",
                "value": "s3cr3t",
                "token": "sb_x",
                "nested": {"password": "p", "ok": 1},
                "list": [{"payload": "p"}, {"ok": 2}],
            }),
        )
        .unwrap();
        let line = std::fs::read_to_string(sink.path()).unwrap();
        assert!(line.contains("demo"));
        assert!(!line.contains("s3cr3t"));
        assert!(!line.contains("sb_x"));
        assert!(!line.contains("\"password\""));
        assert!(!line.contains("\"payload\""));
        assert!(line.contains("\"ok\":2"));
    }

    #[test]
    fn collects_secret_names() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let sink = AuditSink::new(&path);
        sink.emit("issue", json!({"secret": "a"})).unwrap();
        sink.emit("issue", json!({"secret": "b"})).unwrap();
        sink.emit("gc", json!({})).unwrap();
        let names = secret_names_in(&path);
        assert_eq!(names.iter().collect::<Vec<_>>(), vec!["a", "b"]);
        assert!(secret_names_in(&dir.path().join("missing")).is_empty());
    }

    #[test]
    fn non_object_fields_are_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let sink = AuditSink::new(dir.path().join("audit.jsonl"));
        sink.emit("gc", json!([1, 2, 3])).unwrap();
        let value: Value =
            serde_json::from_str(std::fs::read_to_string(sink.path()).unwrap().trim()).unwrap();
        assert_eq!(value["event"], "gc");
        assert!(value.get("0").is_none());
    }
}
