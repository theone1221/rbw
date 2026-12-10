#![allow(dead_code)]
//! SQLite 读写。
//!
//! 只负责"把行读出来 / 写回去"，状态合法性全部交给 [`super::model`] 的纯函数。
//! 连接是 `Mutex<Connection>`：broker 的写入量很小，串行化换来的是不需要连接池。

use super::model::{self, RequestRow, RequestState, TokenRow};
use crate::domain::Mode;
use anyhow::{Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;
use std::sync::Mutex;

/// 连接池化后的约束：并发写只有一条连接，读也走同一把锁。
type Locked = Mutex<Connection>;

#[derive(Debug)]
pub struct Store {
    conn: Locked,
}

/// 请求状态迁移的结果，供调用方写审计。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestOutcome {
    /// 新建请求。
    Created(RequestRow),
    /// 命中窗口内已有的活跃请求，不新建。
    Deduped(RequestRow),
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        let mut conn = Connection::open(path)
            .with_context(|| format!("打开 token DB 失败: {}", path.display()))?;
        Self::configure(&conn)?;
        super::migrations::apply(&mut conn).context("执行 schema 迁移失败")?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub fn open_in_memory() -> Result<Self> {
        let mut conn = Connection::open_in_memory()?;
        Self::configure(&conn)?;
        super::migrations::apply(&mut conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn configure(conn: &Connection) -> Result<()> {
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        Ok(())
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>> {
        self.conn
            .lock()
            .map_err(|_| anyhow::anyhow!("token DB 连接锁已中毒"))
    }

    pub fn schema_version(&self) -> Result<i64> {
        let conn = self.lock()?;
        Ok(conn.query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
            [],
            |row| row.get(0),
        )?)
    }

    // ---- tokens ---------------------------------------------------------

    pub fn insert_token(&self, row: &TokenRow, token_hash: &str, replay_key: &str) -> Result<()> {
        model::validate_token(row)?;
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO tokens (
                id, token_hash, secret, tier, principal, label, issuer, reason, force,
                created_at, expires_at, used_at, revoked_at, max_uses, uses, request_id,
                replay_key
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9,
                ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17
             )",
            params![
                row.id,
                token_hash,
                row.secret,
                row.tier.as_str(),
                row.principal.to_string(),
                row.label,
                row.issuer.to_string(),
                row.reason,
                i64::from(row.force),
                row.created_at,
                row.expires_at,
                row.used_at,
                row.revoked_at,
                row.max_uses,
                row.uses,
                row.request_id,
                replay_key,
            ],
        )
        .context("写入 token 失败")?;
        Ok(())
    }

    /// 按哈希查 token；不存在返回 `None`。
    pub fn find_token(&self, token_hash: &str) -> Result<Option<TokenRow>> {
        self.find_token_by("token_hash", token_hash, "replay_key")
    }

    /// 按 replay key（principal + token 的哈希）查；用于把重放和普通失败区分开。
    pub fn find_token_by_replay(&self, replay_key: &str) -> Result<Option<TokenRow>> {
        self.find_token_by("replay_key", replay_key, "token_hash")
    }

    fn find_token_by(&self, column: &str, value: &str, other: &str) -> Result<Option<TokenRow>> {
        let conn = self.lock()?;
        // 列名来自本模块的两个常量，不拼接外部输入。
        let mut stmt = conn.prepare(&format!(
            "SELECT {TOKEN_COLUMNS}, {other} FROM tokens WHERE {column} = ?1"
        ))?;
        stmt.query_row(params![value], row_to_token)
            .optional()
            .context("查询 token 失败")
    }

    pub fn list_tokens(&self, principal: Option<&str>) -> Result<Vec<TokenRow>> {
        let conn = self.lock()?;
        let mut stmt = match principal {
            Some(_) => conn.prepare(&format!(
                "SELECT {TOKEN_COLUMNS} FROM tokens WHERE principal = ?1 ORDER BY created_at"
            ))?,
            None => conn.prepare(&format!(
                "SELECT {TOKEN_COLUMNS} FROM tokens ORDER BY created_at"
            ))?,
        };
        let mapped = match principal {
            Some(principal) => stmt.query_map(params![principal], row_to_token)?,
            None => stmt.query_map([], row_to_token)?,
        };
        Ok(mapped.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// 撤销；已撤销的保持不变（幂等）。
    pub fn revoke_token(&self, id: &str, by: &str, reason: &str, now: i64) -> Result<bool> {
        let conn = self.lock()?;
        let changed = conn.execute(
            "UPDATE tokens SET revoked_at = ?2, revoked_by = ?3, revoked_reason = ?4
             WHERE id = ?1 AND revoked_at IS NULL",
            params![id, now, by, reason],
        )?;
        Ok(changed > 0)
    }

    /// 记录一次成功兑现。
    ///
    /// - `single`：写入 `used_at`，次数用尽；
    /// - `reuse`：只累加次数，并按调用方算好的 `new_expires_at` 收窄有效期；
    /// - `max_uses > 0` 的有界复用：次数用尽后一并写入 `used_at`。
    pub fn record_use(
        &self,
        id: &str,
        mode: Mode,
        max_uses: i64,
        new_expires_at: i64,
        now: i64,
    ) -> Result<()> {
        let conn = self.lock()?;
        let marked = conn.execute(
            "UPDATE tokens
             SET uses = uses + 1,
                 expires_at = ?2,
                 used_at = CASE WHEN ?3 = 'single' OR (?4 > 0 AND uses + 1 >= ?4) THEN ?5 ELSE used_at END
             WHERE id = ?1",
            params![id, new_expires_at, mode.as_str(), max_uses, now],
        );
        marked.context("更新 token 使用计数失败")?;
        Ok(())
    }

    // ---- requests -------------------------------------------------------

    pub fn insert_request(&self, row: &RequestRow, req_hash: &str) -> Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO requests (
                id, secret, requester, approver, force, label, reason, state,
                created_at, expires_at, approved_at, consumed_at, req_hash,
                 requested_ttl, approved_ttl, mode, superseded_by, tier
             ) VALUES (
                 ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18
             )",
            params![
                row.id,
                row.secret,
                row.requester.to_string(),
                row.approver.as_ref().map(ToString::to_string),
                i64::from(row.force),
                row.label,
                row.reason,
                row.state.as_str(),
                row.created_at,
                row.expires_at,
                row.approved_at,
                row.consumed_at,
                req_hash,
                row.requested_ttl,
                row.approved_ttl,
                row.mode.as_str(),
                row.superseded_by,
                row.tier.as_str(),
            ],
        )
        .context("写入请求失败")?;
        Ok(())
    }

    pub fn find_request(&self, id: &str) -> Result<Option<RequestRow>> {
        let conn = self.lock()?;
        conn.query_row(
            &format!("SELECT {REQUEST_COLUMNS} FROM requests WHERE id = ?1"),
            params![id],
            row_to_request,
        )
        .optional()
        .context("查询请求失败")
    }

    /// 去重：同 principal + secret + label 且仍在窗口内的活跃请求。
    pub fn find_active_request(
        &self,
        requester: &str,
        secret: &str,
        label: &str,
        now: i64,
    ) -> Result<Option<RequestRow>> {
        let conn = self.lock()?;
        let found = conn
            .query_row(
                &format!(
                    "SELECT {REQUEST_COLUMNS} FROM requests
                     WHERE requester = ?1 AND secret = ?2 AND label = ?3
                       AND state IN ('pending', 'approved')
                       AND superseded_by IS NULL
                       AND expires_at > ?4
                     ORDER BY created_at DESC LIMIT 1"
                ),
                params![requester, secret, label, now],
                row_to_request,
            )
            .optional()?;
        Ok(found)
    }

    /// 把被取代的旧请求标记为 superseded，指向新请求。
    pub fn supersede(&self, old_id: &str, new_id: &str) -> Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE requests SET superseded_by = ?2 WHERE id = ?1 AND superseded_by IS NULL",
            params![old_id, new_id],
        )?;
        Ok(())
    }

    pub fn approve_request(
        &self,
        id: &str,
        approver: &str,
        approved_ttl: i64,
        mode: &str,
        expires_at: i64,
        now: i64,
    ) -> Result<bool> {
        let conn = self.lock()?;
        let changed = conn.execute(
            "UPDATE requests
             SET state = 'approved', approver = ?2, approved_ttl = ?3, mode = ?4,
                 approved_at = ?5, expires_at = ?6
             WHERE id = ?1 AND state = 'pending' AND superseded_by IS NULL",
            params![id, approver, approved_ttl, mode, now, expires_at],
        )?;
        Ok(changed > 0)
    }

    pub fn deny_request(&self, id: &str, approver: &str, now: i64) -> Result<bool> {
        let conn = self.lock()?;
        let changed = conn.execute(
            "UPDATE requests
             SET state = 'denied', approver = ?2, approved_at = ?3
             WHERE id = ?1 AND state = 'pending' AND superseded_by IS NULL",
            params![id, approver, now],
        )?;
        Ok(changed > 0)
    }

    /// 把到期的活跃请求标记为 expired，返回受影响条数。
    ///
    /// 被取代的旧请求不会单独迁移，它们本就不参与去重与审批；
    /// 保留原状态便于审计回溯，因此这里只处理真正过期的那批。
    pub fn expire_due(&self, now: i64) -> Result<usize> {
        let conn = self.lock()?;
        Ok(conn.execute(
            "UPDATE requests SET state = 'expired'
             WHERE state IN ('pending', 'approved')
               AND superseded_by IS NULL
               AND expires_at <= ?1",
            params![now],
        )?)
    }

    /// 把过期但仍"有效"的凭证标记为 revoked，返回受影响条数。
    ///
    /// 凭证的过期判定本身是 `now >= expires_at`（见 `model::TokenRow::admit`），
    /// 这里只是把库里状态同步过去，让 `list_tokens` 之类的读取不再把过期凭证
    /// 当成可用凭证。
    pub fn expire_tokens(&self, now: i64) -> Result<usize> {
        let conn = self.lock()?;
        Ok(conn.execute(
            "UPDATE tokens
             SET revoked_at = COALESCE(revoked_at, ?1),
                 revoked_reason = COALESCE(revoked_reason, 'expired')
             WHERE revoked_at IS NULL
               AND expires_at <= ?1",
            params![now],
        )?)
    }

    /// 消耗 `single` 或 `reuse` 的已批准请求；`reuse` 只累加 `consumed_at`，不失效。
    pub fn consume_request(&self, id: &str, now: i64) -> Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE requests SET state = CASE WHEN mode = 'single' THEN 'consumed' ELSE state END,
                 consumed_at = ?2
             WHERE id = ?1 AND state = 'approved'",
            params![id, now],
        )?;
        Ok(())
    }
}

const TOKEN_COLUMNS: &str = "id, secret, tier, principal, label, issuer, reason, force,
    created_at, expires_at, used_at, revoked_at, max_uses, uses, request_id";

const REQUEST_COLUMNS: &str = "id, secret, requester, approver, force, label, reason, state,
    created_at, expires_at, requested_ttl, approved_ttl, mode, approved_at, consumed_at,
    superseded_by, tier";

fn row_to_token(row: &rusqlite::Row<'_>) -> rusqlite::Result<TokenRow> {
    let tier: String = row.get("tier")?;
    let principal: String = row.get("principal")?;
    let issuer: String = row.get("issuer")?;
    let to_anyhow = |error: anyhow::Error| {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::other(error.to_string())),
        )
    };
    Ok(TokenRow {
        id: row.get("id")?,
        secret: row.get("secret")?,
        tier: model::parse_tier(&tier).map_err(to_anyhow)?,
        principal: model::parse_principal(&principal).map_err(to_anyhow)?,
        label: row.get("label")?,
        issuer: model::parse_principal(&issuer).map_err(to_anyhow)?,
        reason: row.get("reason")?,
        force: row.get::<_, i64>("force")? != 0,
        created_at: row.get("created_at")?,
        expires_at: row.get("expires_at")?,
        used_at: row.get("used_at")?,
        revoked_at: row.get("revoked_at")?,
        max_uses: row.get("max_uses")?,
        uses: row.get("uses")?,
        request_id: row.get("request_id")?,
    })
}

fn row_to_request(row: &rusqlite::Row<'_>) -> rusqlite::Result<RequestRow> {
    let requester: String = row.get("requester")?;
    let approver: Option<String> = row.get("approver")?;
    let state: String = row.get("state")?;
    let mode: String = row.get("mode")?;
    let tier: String = row.get("tier")?;
    let to_anyhow = |error: anyhow::Error| {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::other(error.to_string())),
        )
    };
    Ok(RequestRow {
        id: row.get("id")?,
        secret: row.get("secret")?,
        requester: model::parse_principal(&requester).map_err(to_anyhow)?,
        approver: approver
            .as_deref()
            .map(model::parse_principal)
            .transpose()
            .map_err(to_anyhow)?,
        tier: model::parse_tier(&tier).map_err(to_anyhow)?,
        force: row.get::<_, i64>("force")? != 0,
        label: row.get("label")?,
        reason: row.get("reason")?,
        state: RequestState::parse(&state).map_err(to_anyhow)?,
        created_at: row.get("created_at")?,
        expires_at: row.get("expires_at")?,
        requested_ttl: row.get("requested_ttl")?,
        approved_ttl: row.get("approved_ttl")?,
        mode: model::parse_mode(&mode).map_err(to_anyhow)?,
        approved_at: row.get("approved_at")?,
        consumed_at: row.get("consumed_at")?,
        superseded_by: row.get("superseded_by")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{Mode, Principal, Tier};
    use crate::store::model::{RequestState, TokenRow};

    fn store() -> Store {
        Store::open_in_memory().unwrap()
    }

    fn token_row(id: &str, tier: Tier, max_uses: i64) -> TokenRow {
        TokenRow {
            id: id.to_owned(),
            secret: "demo".to_owned(),
            tier,
            principal: Principal::parse("uid:1001").unwrap(),
            label: "ci".to_owned(),
            issuer: Principal::parse("uid:0").unwrap(),
            reason: String::new(),
            force: false,
            created_at: 0,
            expires_at: 100,
            used_at: None,
            revoked_at: None,
            max_uses,
            uses: 0,
            request_id: None,
        }
    }

    fn request_row(id: &str, requester: &str, state: RequestState, expires_at: i64) -> RequestRow {
        RequestRow {
            id: id.to_owned(),
            secret: "hq".to_owned(),
            requester: Principal::parse(requester).unwrap(),
            approver: None,
            tier: Tier::High,
            force: false,
            label: String::new(),
            reason: String::new(),
            state,
            created_at: 0,
            expires_at,
            requested_ttl: 60,
            approved_ttl: 0,
            mode: Mode::Single,
            approved_at: None,
            consumed_at: None,
            superseded_by: None,
        }
    }

    #[test]
    fn token_round_trips_by_hash_and_replay_key() {
        let store = store();
        store
            .insert_token(&token_row("t1", Tier::High, 1), "hash-1", "replay-1")
            .unwrap();

        let by_hash = store.find_token("hash-1").unwrap().unwrap();
        assert_eq!(by_hash.id, "t1");
        assert_eq!(by_hash.tier, Tier::High);
        assert_eq!(by_hash.principal, Principal::parse("uid:1001").unwrap());

        let by_replay = store.find_token_by_replay("replay-1").unwrap().unwrap();
        assert_eq!(by_replay.id, "t1");

        assert!(store.find_token("hash-missing").unwrap().is_none());
        assert!(store
            .find_token_by_replay("replay-missing")
            .unwrap()
            .is_none());
    }

    #[test]
    fn list_tokens_filters_by_principal() {
        let store = store();
        store
            .insert_token(&token_row("t1", Tier::High, 1), "h1", "r1")
            .unwrap();
        let other = TokenRow {
            principal: Principal::parse("uid:1002").unwrap(),
            ..token_row("t2", Tier::Low, 0)
        };
        store.insert_token(&other, "h2", "r2").unwrap();

        assert_eq!(store.list_tokens(None).unwrap().len(), 2);
        let mine = store.list_tokens(Some("uid:1001")).unwrap();
        assert_eq!(mine.len(), 1);
        assert_eq!(mine[0].id, "t1");
        assert_eq!(store.list_tokens(Some("uid:404")).unwrap().len(), 0);
    }

    #[test]
    fn invalid_token_is_rejected_by_the_store() {
        let store = store();
        // medium 不允许 reuse（max_uses = 0）。
        let bad = token_row("bad", Tier::Medium, 0);
        assert!(store.insert_token(&bad, "h", "r").is_err());
        assert_eq!(store.list_tokens(None).unwrap().len(), 0);
    }

    #[test]
    fn supersede_marks_the_old_request_once() {
        let store = store();
        store
            .insert_request(
                &request_row("r1", "uid:1001", RequestState::Pending, 60),
                "q1",
            )
            .unwrap();
        assert!(store
            .find_active_request("uid:1001", "hq", "", 1)
            .unwrap()
            .is_some());

        store.supersede("r1", "r2").unwrap();
        let row = store.find_request("r1").unwrap().unwrap();
        assert_eq!(row.superseded_by.as_deref(), Some("r2"));
        // 被取代后不再参与去重。
        assert!(store
            .find_active_request("uid:1001", "hq", "", 1)
            .unwrap()
            .is_none());

        // 幂等：已有 superseded_by 时不被覆盖。
        store.supersede("r1", "r3").unwrap();
        assert_eq!(
            store
                .find_request("r1")
                .unwrap()
                .unwrap()
                .superseded_by
                .as_deref(),
            Some("r2")
        );
    }

    #[test]
    fn reopen_on_disk_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tokens.db");

        let first = Store::open(&path).unwrap();
        assert_eq!(first.schema_version().unwrap(), 2);
        first
            .insert_token(&token_row("t1", Tier::High, 1), "h1", "r1")
            .unwrap();
        drop(first);

        // 第二次打开不应重跑迁移，也不应丢数据。
        let second = Store::open(&path).unwrap();
        assert_eq!(second.schema_version().unwrap(), 2);
        assert!(second.find_token("h1").unwrap().is_some());
        assert_eq!(second.list_tokens(None).unwrap().len(), 1);
    }

    #[test]
    fn corrupt_state_is_rejected_at_write_time() {
        let store = store();
        {
            let conn = store.conn.lock().unwrap();
            // 触发器把非法 tier 拦在写入阶段，读取侧不可能看到坏数据。
            let result = conn.execute(
                "INSERT INTO tokens (id, token_hash, secret, tier, principal, issuer,
                    created_at, expires_at, max_uses, uses)
                 VALUES ('x', 'hx', 'demo', 'nope', 'uid:1', 'uid:0', 0, 100, 1, 0)",
                [],
            );
            assert!(result.is_err(), "非法 tier 必须在写入时被拒绝");
        }
        assert!(store.find_token("hx").unwrap().is_none());
    }
}
