//! The local call log and its row binding for history imports.

use rusqlite::ToSql;

use crate::error::Result;
use crate::model::CallRecord;
use crate::observer::Table;

use super::Store;

impl Store {
    pub fn upsert_call(&self, c: &CallRecord) -> Result<()> {
        self.lock().execute(
            &format!(
                "{CALL_INSERT} ON CONFLICT(id) DO UPDATE SET
                 peer_user_id = excluded.peer_user_id, peer_name = excluded.peer_name,
                 direction = excluded.direction, status = excluded.status,
                 started_at = excluded.started_at, ended_at = excluded.ended_at,
                 duration_seconds = excluded.duration_seconds"
            ),
            call_params(c).as_slice(),
        )?;
        self.notify(Table::Calls, vec![c.id.clone()]);
        Ok(())
    }

    /// Removes one entry from the call log; false: no such row.
    pub fn delete_call(&self, id: &str) -> Result<bool> {
        let removed = self
            .lock()
            .execute("DELETE FROM calls WHERE id = ?1", [id])?;
        if removed > 0 {
            self.notify(Table::Calls, vec![id.to_string()]);
        }
        Ok(removed > 0)
    }

    /// Empties the call log; how many entries it held. The observer is told the ids removed, once,
    /// and nothing when the log was already empty.
    pub fn delete_all_calls(&self) -> Result<u32> {
        let mut ids = {
            let conn = self.lock();
            let mut stmt = conn.prepare("DELETE FROM calls RETURNING id")?;
            stmt.query_map([], |row| row.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?
        };
        let removed = ids.len() as u32;
        ids.sort();
        self.notify(Table::Calls, ids);
        Ok(removed)
    }

    /// The call log, newest first.
    pub fn calls(&self, limit: u32) -> Result<Vec<CallRecord>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT id, peer_user_id, peer_name, direction, status, started_at, ended_at, duration_seconds
             FROM calls ORDER BY started_at IS NULL, started_at DESC, id LIMIT ?1",
        )?;
        let rows = stmt
            .query_map([limit], |row| {
                Ok(CallRecord {
                    id: row.get(0)?,
                    peer_user_id: row.get(1)?,
                    peer_name: row.get(2)?,
                    direction: row.get(3)?,
                    status: row.get(4)?,
                    started_at: row.get(5)?,
                    ended_at: row.get(6)?,
                    duration_seconds: row.get(7)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }
}

/// A call row; the call-log writer updates it, while history only inserts absent rows.
pub(super) const CALL_INSERT: &str = "INSERT INTO calls
    (id, peer_user_id, peer_name, direction, status, started_at, ended_at, duration_seconds)
    VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)";

pub(super) fn call_params(c: &CallRecord) -> [&dyn ToSql; 8] {
    [
        &c.id,
        &c.peer_user_id,
        &c.peer_name,
        &c.direction,
        &c.status,
        &c.started_at,
        &c.ended_at,
        &c.duration_seconds,
    ]
}
