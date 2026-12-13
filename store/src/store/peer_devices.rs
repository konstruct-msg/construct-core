//! The set of devices held for each peer account.

use rusqlite::params;

use crate::error::Result;
use crate::model::PeerDevice;
use crate::observer::Table;

use super::{Insert, Store};

impl Store {
    /// Record a device of an account. An id already known keeps its first account: a server that
    /// later names another account for the same device is not believed (iOS
    /// `SessionAddressing.recordDevices`, "PEER_DEVICE_REHOMED").
    pub fn record_peer_device(&self, d: &PeerDevice) -> Result<Insert> {
        let added = self.lock().execute(
            "INSERT OR IGNORE INTO peer_devices (device_id, account_id, identity_key, first_seen_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![d.device_id, d.account_id, d.identity_key, d.first_seen_at],
        )?;
        if added > 0 {
            self.notify(Table::PeerDevices, vec![d.device_id.clone()]);
            Ok(Insert::Inserted)
        } else {
            Ok(Insert::AlreadyPresent)
        }
    }

    /// An account's devices, oldest first. The device a single-device peer has always had stays
    /// first, and the order is the same on every run: devices recorded from one bundle answer
    /// share a millisecond, so `device_id` breaks the tie rather than the table's row order.
    pub fn peer_devices(&self, account_id: &str) -> Result<Vec<PeerDevice>> {
        self.select_peer_devices(
            "WHERE account_id = ?1 ORDER BY first_seen_at, device_id",
            [account_id],
        )
    }

    /// One device by id, whichever account it was recorded for.
    pub fn peer_device(&self, device_id: &str) -> Result<Option<PeerDevice>> {
        Ok(self
            .select_peer_devices("WHERE device_id = ?1", [device_id])?
            .pop())
    }

    /// Every recorded device of every account, in the per-account order above.
    pub fn all_peer_devices(&self) -> Result<Vec<PeerDevice>> {
        self.select_peer_devices("ORDER BY account_id, first_seen_at, device_id", [])
    }

    fn select_peer_devices<P: rusqlite::Params>(
        &self,
        clause: &str,
        params: P,
    ) -> Result<Vec<PeerDevice>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(&format!(
            "SELECT device_id, account_id, identity_key, first_seen_at FROM peer_devices {clause}"
        ))?;
        let rows = stmt
            .query_map(params, |row| {
                Ok(PeerDevice {
                    device_id: row.get(0)?,
                    account_id: row.get(1)?,
                    identity_key: row.get(2)?,
                    first_seen_at: row.get(3)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Forget an account's devices the server no longer lists. An empty `active` forgets nothing:
    /// it cannot be told from a server that does not send the list (iOS `reconcileDevices`).
    pub fn retain_peer_devices(&self, account_id: &str, active: &[String]) -> Result<Vec<String>> {
        if active.is_empty() {
            return Ok(Vec::new());
        }
        let removed = {
            let mut conn = self.lock();
            let tx = conn.transaction()?;
            let stale: Vec<String> = {
                let mut stmt =
                    tx.prepare("SELECT device_id FROM peer_devices WHERE account_id = ?1")?;
                stmt.query_map([account_id], |row| row.get::<_, String>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?
                    .into_iter()
                    .filter(|id| !active.contains(id))
                    .collect()
            };
            for id in &stale {
                tx.execute("DELETE FROM peer_devices WHERE device_id = ?1", [id])?;
            }
            tx.commit()?;
            stale
        };
        self.notify(Table::PeerDevices, removed.clone());
        Ok(removed)
    }
}
