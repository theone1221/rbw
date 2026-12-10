#![allow(dead_code)]
//! schema 版本与迁移。
//!
//! 每条迁移是一个 `(版本, SQL)` 元组，按版本号顺序执行，未执行过的才跑，
//! 跑完把版本写进 `schema_migrations`。整个迁移过程在一个事务里，失败即回滚。
//!
//! 迁移只允许追加：已发布版本的 SQL 不得修改，否则老库会停在旧形态上。

use rusqlite::{Connection, Result as SqlResult};

pub struct Migration {
    pub version: i64,
    pub name: &'static str,
    pub sql: &'static str,
}

/// 目标 schema 版本。
pub const TARGET_VERSION: i64 = 2;

/// schema 1：`feat/broker-v0.1` 原有形态。
const V1: &str = r"
CREATE TABLE tokens (
    id             TEXT PRIMARY KEY,
    token_hash     TEXT NOT NULL UNIQUE,
    secret         TEXT NOT NULL,
    tier           TEXT NOT NULL,
    principal      TEXT NOT NULL,
    label          TEXT NOT NULL DEFAULT '',
    issuer         TEXT NOT NULL,
    reason         TEXT NOT NULL DEFAULT '',
    force          INTEGER NOT NULL DEFAULT 0,
    created_at     INTEGER NOT NULL,
    expires_at     INTEGER NOT NULL,
    used_at        INTEGER,
    revoked_at     INTEGER,
    revoked_by     TEXT,
    revoked_reason TEXT,
    max_uses       INTEGER NOT NULL DEFAULT 1,
    uses           INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX idx_tokens_secret    ON tokens(secret);
CREATE INDEX idx_tokens_principal ON tokens(principal);
CREATE INDEX idx_tokens_expires   ON tokens(expires_at);

CREATE TABLE requests (
    id         TEXT PRIMARY KEY,
    secret     TEXT NOT NULL,
    requester  TEXT NOT NULL,
    approver   TEXT,
    force      INTEGER NOT NULL DEFAULT 0,
    label      TEXT NOT NULL DEFAULT '',
    reason     TEXT NOT NULL DEFAULT '',
    state      TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    approved_at INTEGER,
    consumed_at INTEGER,
    req_hash   TEXT UNIQUE
);

CREATE INDEX idx_requests_state     ON requests(state);
CREATE INDEX idx_requests_requester ON requests(requester);
CREATE INDEX idx_requests_secret    ON requests(secret);
";

/// schema 2：`requested_ttl` / `approved_ttl` / `mode` / `superseded_by`，
/// token 关联请求；状态用 CHECK 约束收口。
const V2: &str = r"
ALTER TABLE requests ADD COLUMN requested_ttl INTEGER NOT NULL DEFAULT 0;
ALTER TABLE requests ADD COLUMN approved_ttl  INTEGER NOT NULL DEFAULT 0;
ALTER TABLE requests ADD COLUMN mode          TEXT    NOT NULL DEFAULT 'single';
ALTER TABLE requests ADD COLUMN superseded_by TEXT;

ALTER TABLE tokens   ADD COLUMN request_id    TEXT;
ALTER TABLE tokens   ADD COLUMN replay_key    TEXT;
ALTER TABLE requests ADD COLUMN tier          TEXT NOT NULL DEFAULT 'high';

CREATE INDEX idx_requests_dedupe ON requests(requester, secret, label, created_at);
CREATE INDEX idx_tokens_request  ON tokens(request_id);

CREATE TRIGGER requests_state_check
BEFORE INSERT ON requests
WHEN NEW.state NOT IN ('pending', 'approved', 'denied', 'expired', 'consumed')
BEGIN
    SELECT RAISE(ABORT, 'requests.state 非法');
END;

CREATE TRIGGER requests_state_check_update
BEFORE UPDATE OF state ON requests
WHEN NEW.state NOT IN ('pending', 'approved', 'denied', 'expired', 'consumed')
BEGIN
    SELECT RAISE(ABORT, 'requests.state 非法');
END;

CREATE TRIGGER requests_mode_check
BEFORE INSERT ON requests
WHEN NEW.mode NOT IN ('single', 'reuse')
BEGIN
    SELECT RAISE(ABORT, 'requests.mode 非法');
END;

CREATE TRIGGER requests_force_check
BEFORE INSERT ON requests
WHEN NEW.force NOT IN (0, 1)
BEGIN
    SELECT RAISE(ABORT, 'requests.force 只允许 0/1');
END;

CREATE TRIGGER requests_tier_check
BEFORE INSERT ON requests
WHEN NEW.tier NOT IN ('high', 'medium', 'low')
BEGIN
    SELECT RAISE(ABORT, 'requests.tier 非法');
END;

CREATE TRIGGER tokens_tier_check
BEFORE INSERT ON tokens
WHEN NEW.tier NOT IN ('high', 'medium', 'low')
BEGIN
    SELECT RAISE(ABORT, 'tokens.tier 非法');
END;

CREATE TRIGGER tokens_force_check
BEFORE INSERT ON tokens
WHEN NEW.force NOT IN (0, 1)
BEGIN
    SELECT RAISE(ABORT, 'tokens.force 只允许 0/1');
END;
";

pub const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        name: "initial",
        sql: V1,
    },
    Migration {
        version: 2,
        name: "ttl-mode-and-request-link",
        sql: V2,
    },
];

pub fn apply(conn: &mut Connection) -> SqlResult<()> {
    let tx = conn.transaction()?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
            version    INTEGER PRIMARY KEY,
            applied_at INTEGER NOT NULL
        )",
    )?;
    let current: i64 = tx.query_row(
        "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
        [],
        |row| row.get(0),
    )?;
    if current > TARGET_VERSION {
        return Err(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_ERROR),
            Some(format!(
                "库存 schema 版本 {current} 高于程序支持的 {TARGET_VERSION}"
            )),
        ));
    }

    let now = crate::audit::now();
    for migration in MIGRATIONS.iter().filter(|m| m.version > current) {
        tx.execute_batch(migration.sql)?;
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
            rusqlite::params![migration.version, now],
        )?;
    }
    tx.commit()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn version_of(conn: &Connection) -> i64 {
        conn.query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
            [],
            |row| row.get(0),
        )
        .unwrap()
    }

    #[test]
    fn migrations_are_ordered_and_unique() {
        let mut last = 0;
        for migration in MIGRATIONS {
            assert!(migration.version > last, "{} 顺序错误", migration.name);
            last = migration.version;
        }
        assert_eq!(last, TARGET_VERSION);
    }

    #[test]
    fn applies_to_target_once() {
        let mut conn = Connection::open_in_memory().unwrap();
        apply(&mut conn).unwrap();
        assert_eq!(version_of(&conn), TARGET_VERSION);
        apply(&mut conn).unwrap();
        assert_eq!(version_of(&conn), TARGET_VERSION);
        let rows: i64 = conn
            .query_row("SELECT COUNT(*) FROM schema_migrations", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(i64::try_from(MIGRATIONS.len()).unwrap(), rows);
    }

    #[test]
    fn schema_2_columns_exist() {
        let mut conn = Connection::open_in_memory().unwrap();
        apply(&mut conn).unwrap();
        for (table, column) in [
            ("requests", "requested_ttl"),
            ("requests", "approved_ttl"),
            ("requests", "mode"),
            ("requests", "superseded_by"),
            ("tokens", "request_id"),
        ] {
            let sql = format!("SELECT {column} FROM {table} LIMIT 0");
            conn.prepare(&sql)
                .unwrap_or_else(|error| panic!("{table}.{column}: {error}"));
        }
    }

    #[test]
    fn invalid_state_is_rejected_by_the_database() {
        let mut conn = Connection::open_in_memory().unwrap();
        apply(&mut conn).unwrap();
        let result = conn.execute(
            "INSERT INTO requests (id, secret, requester, state, created_at, expires_at)
             VALUES ('r1', 'demo', 'uid:1', 'bogus', 1, 2)",
            [],
        );
        assert!(result.is_err());
    }

    #[test]
    fn over_supported_schema_is_refused() {
        let mut conn = Connection::open_in_memory().unwrap();
        apply(&mut conn).unwrap();
        conn.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (99, 1)",
            [],
        )
        .unwrap();
        assert!(apply(&mut conn).is_err());
    }
}
