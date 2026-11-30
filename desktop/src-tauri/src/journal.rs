use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Local single-writer execution journal matching Python `NodeJournal` (ADR-005).
pub struct NodeJournal {
    path: PathBuf,
}

impl NodeJournal {
    pub fn new(path: impl AsRef<Path>) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
        }
    }

    fn connect(&self) -> Result<Connection, String> {
        let conn = Connection::open(&self.path).map_err(|e| format!("open journal db failed: {e}"))?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS attempts (
                digest TEXT PRIMARY KEY,
                target TEXT NOT NULL,
                status TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS approvals (
                digest TEXT PRIMARY KEY,
                authorization TEXT NOT NULL
            );",
        )
        .map_err(|e| format!("init journal schema failed: {e}"))?;
        Ok(conn)
    }

    pub fn record_approval(&self, digest: &str, node_id: &str, authorization: &Value) -> Result<(), String> {
        let mut conn = self.connect()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("begin tx failed: {e}"))?;
        Self::assert_available_tx(&tx, digest, node_id)?;
        let existing: Option<i64> = tx
            .query_row("SELECT 1 FROM approvals WHERE digest = ?1", params![digest], |r| r.get(0))
            .optional()
            .map_err(|e| format!("query approval failed: {e}"))?;
        if existing.is_some() {
            return Err("This approval already exists.".to_string());
        }
        let encoded = serde_json::to_string(authorization).map_err(|e| format!("serialize approval failed: {e}"))?;
        tx.execute(
            "INSERT INTO approvals (digest, authorization) VALUES (?1, ?2)",
            params![digest, encoded],
        )
        .map_err(|e| format!("insert approval failed: {e}"))?;
        tx.commit().map_err(|e| format!("commit approval failed: {e}"))?;
        Ok(())
    }

    pub fn begin(&self, digest: &str, node_id: &str) -> Result<(), String> {
        let mut conn = self.connect()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("begin tx failed: {e}"))?;
        Self::assert_available_tx(&tx, digest, node_id)?;
        let approved: Option<i64> = tx
            .query_row("SELECT 1 FROM approvals WHERE digest = ?1", params![digest], |r| r.get(0))
            .optional()
            .map_err(|e| format!("query approval failed: {e}"))?;
        if approved.is_none() {
            return Err("No matching operator approval was recorded.".to_string());
        }
        tx.execute(
            "INSERT INTO attempts (digest, target, status) VALUES (?1, ?2, 'pending')",
            params![digest, node_id],
        )
        .map_err(|e| format!("insert pending attempt failed: {e}"))?;
        tx.commit().map_err(|e| format!("commit pending attempt failed: {e}"))?;
        Ok(())
    }

    pub fn cancel(&self, digest: &str, node_id: &str) -> Result<(), String> {
        let mut conn = self.connect()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("begin cancel tx failed: {e}"))?;
        Self::assert_available_tx(&tx, digest, node_id)?;
        tx.execute(
            "INSERT INTO attempts (digest, target, status) VALUES (?1, ?2, 'cancelled')",
            params![digest, node_id],
        )
        .map_err(|e| format!("insert cancelled attempt failed: {e}"))?;
        tx.commit().map_err(|e| format!("commit cancel tx failed: {e}"))?;
        Ok(())
    }

    pub fn finish(&self, digest: &str, status: &str) -> Result<(), String> {
        let conn = self.connect()?;
        let changed = conn
            .execute(
                "UPDATE attempts SET status = ?1 WHERE digest = ?2 AND status = 'pending'",
                params![status, digest],
            )
            .map_err(|e| format!("finish attempt failed: {e}"))?;
        if changed != 1 {
            return Err("Node journal requires reconciliation.".to_string());
        }
        Ok(())
    }

    pub fn reconcile_pending(&self, node_id: &str, guest_observation: &Value) -> Result<usize, String> {
        let observed_id = guest_observation.get("node_id").and_then(|v| v.as_str());
        if observed_id != Some(node_id) {
            return Ok(0);
        }
        if guest_observation.get("pending").and_then(|v| v.as_bool()).unwrap_or(false) {
            return Ok(0);
        }
        let applied_digest = guest_observation
            .get("owner")
            .and_then(|o| o.get("plan_digest"))
            .and_then(|d| d.as_str())
            .map(ToOwned::to_owned);

        let mut conn = self.connect()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("begin reconcile tx failed: {e}"))?;
        let pending_digests: Vec<String> = {
            let mut stmt = tx
                .prepare("SELECT digest FROM attempts WHERE target = ?1 AND status = 'pending'")
                .map_err(|e| format!("prepare reconcile query failed: {e}"))?;
            let rows = stmt
                .query_map(params![node_id], |r| r.get::<_, String>(0))
                .map_err(|e| format!("query pending attempts failed: {e}"))?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("collect pending attempts failed: {e}"))?
        };
        let count = pending_digests.len();
        for digest in pending_digests {
            let next_status = if applied_digest.as_deref() == Some(digest.as_str()) {
                "applied"
            } else {
                "reconciled"
            };
            tx.execute(
                "UPDATE attempts SET status = ?1 WHERE digest = ?2 AND status = 'pending'",
                params![next_status, digest],
            )
            .map_err(|e| format!("update reconciled attempt failed: {e}"))?;
        }
        tx.commit().map_err(|e| format!("commit reconcile tx failed: {e}"))?;
        Ok(count)
    }

    pub fn status(&self, node_id: Option<&str>) -> Result<BTreeMap<String, String>, String> {
        let conn = self.connect()?;
        let mut out = BTreeMap::new();
        match node_id {
            Some(target) => {
                let mut stmt = conn
                    .prepare("SELECT digest, status FROM attempts WHERE target = ?1 ORDER BY rowid")
                    .map_err(|e| format!("prepare status failed: {e}"))?;
                let rows = stmt
                    .query_map(params![target], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
                    .map_err(|e| format!("query status failed: {e}"))?;
                for row in rows {
                    let (d, s) = row.map_err(|e| format!("read status row failed: {e}"))?;
                    out.insert(d, s);
                }
            }
            None => {
                let mut stmt = conn
                    .prepare("SELECT digest, status FROM attempts ORDER BY rowid")
                    .map_err(|e| format!("prepare status failed: {e}"))?;
                let rows = stmt
                    .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
                    .map_err(|e| format!("query status failed: {e}"))?;
                for row in rows {
                    let (d, s) = row.map_err(|e| format!("read status row failed: {e}"))?;
                    out.insert(d, s);
                }
            }
        }
        Ok(out)
    }

    pub fn has_pending(&self) -> Result<Option<String>, String> {
        let conn = self.connect()?;
        conn.query_row(
            "SELECT target FROM attempts WHERE status = 'pending' ORDER BY rowid LIMIT 1",
            [],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .map_err(|e| format!("check pending failed: {e}"))
    }

    fn assert_available_tx(tx: &Connection, digest: &str, node_id: &str) -> Result<(), String> {
        let busy: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM attempts WHERE target = ?1 AND status = 'pending'",
                params![node_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("check pending attempt failed: {e}"))?;
        if busy.is_some() {
            return Err("Previous node execution requires manual reconciliation.".to_string());
        }
        let used: Option<i64> = tx
            .query_row("SELECT 1 FROM attempts WHERE digest = ?1", params![digest], |r| r.get(0))
            .optional()
            .map_err(|e| format!("check digest reuse failed: {e}"))?;
        if used.is_some() {
            return Err("This node plan has already been dispatched.".to_string());
        }
        Ok(())
    }
}
