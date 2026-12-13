//! Locally issued invites.

use rusqlite::params;

use crate::error::Result;
use crate::model::IssuedInvite;
use crate::observer::Table;

use super::Store;

impl Store {
    /// Record a minted invite, or replace the row of its `jti`.
    pub fn record_issued_invite(&self, invite: &IssuedInvite) -> Result<()> {
        self.lock().execute(
            "INSERT INTO issued_invites (jti, kind, issued_at, ttl_seconds, sitting)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(jti) DO UPDATE SET kind = excluded.kind, issued_at = excluded.issued_at,
                ttl_seconds = excluded.ttl_seconds, sitting = excluded.sitting",
            params![
                invite.jti,
                invite.kind,
                invite.issued_at,
                invite.ttl_seconds,
                invite.sitting
            ],
        )?;
        self.notify(Table::IssuedInvites, vec![invite.jti.clone()]);
        Ok(())
    }

    /// Every invite held, newest first.
    pub fn issued_invites(&self) -> Result<Vec<IssuedInvite>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT jti, kind, issued_at, ttl_seconds, sitting FROM issued_invites
             ORDER BY issued_at DESC, jti",
        )?;
        let rows = stmt
            .query_map([], |row| {
                Ok(IssuedInvite {
                    jti: row.get(0)?,
                    kind: row.get(1)?,
                    issued_at: row.get(2)?,
                    ttl_seconds: row.get(3)?,
                    sitting: row.get(4)?,
                })
            })?
            .collect::<rusqlite::Result<_>>()?;
        Ok(rows)
    }

    /// Forget invites — revoked, or past their life.
    pub fn delete_issued_invites(&self, jtis: &[String]) -> Result<()> {
        let removed = {
            let mut conn = self.lock();
            let tx = conn.transaction()?;
            let mut removed = Vec::new();
            for jti in jtis {
                if tx.execute("DELETE FROM issued_invites WHERE jti = ?1", [jti])? == 1 {
                    removed.push(jti.clone());
                }
            }
            tx.commit()?;
            removed
        };
        self.notify(Table::IssuedInvites, removed);
        Ok(())
    }
}
