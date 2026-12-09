#![allow(dead_code)]
use crate::config::SecretSpec;
use std::fmt;
use zeroize::Zeroizing;

/// 后端取用目标：逻辑名 + 可选的 uuid / 目录 / 字段。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretRef {
    pub name: String,
    pub uuid: Option<String>,
    pub folder: Option<String>,
    pub field: Option<String>,
}

impl SecretRef {
    pub fn from_spec(logical_name: &str, spec: &SecretSpec) -> Self {
        Self {
            name: spec.name_for(logical_name).to_owned(),
            uuid: spec.uuid.clone(),
            folder: spec.folder.clone(),
            field: spec.field.clone(),
        }
    }

    /// uuid 优先于名称。
    pub fn target(&self) -> &str {
        self.uuid.as_deref().unwrap_or(&self.name)
    }
}

/// 密钥值：只在内存中存在，Debug 永远脱敏。
pub struct SecretValue(Zeroizing<String>);

impl SecretValue {
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    pub fn expose(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_ref_and_prefers_uuid() {
        let spec = SecretSpec {
            tier: "medium".to_owned(),
            name: Some("vault:server-name".to_owned()),
            uuid: Some("uuid-1".to_owned()),
            folder: Some("infra".to_owned()),
            field: Some("password".to_owned()),
        };
        let reference = SecretRef::from_spec("logical", &spec);
        assert_eq!(reference.name, "server-name");
        assert_eq!(reference.target(), "uuid-1");
        assert_eq!(reference.folder.as_deref(), Some("infra"));
    }

    #[test]
    fn falls_back_to_logical_name() {
        let spec = SecretSpec {
            tier: "low".to_owned(),
            ..Default::default()
        };
        let reference = SecretRef::from_spec("logical", &spec);
        assert_eq!(reference.name, "logical");
        assert_eq!(reference.target(), "logical");
    }

    #[test]
    fn secret_value_is_redacted_in_debug() {
        let value = SecretValue::new("s3cr3t".to_owned());
        assert_eq!(value.expose(), "s3cr3t");
        assert!(!format!("{value:?}").contains("s3cr3t"));
    }
}
