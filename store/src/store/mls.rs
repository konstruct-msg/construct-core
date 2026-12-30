//! The state of the MLS groups, by record (`decisions/mls-state-is-kept-by-record.md`). What a
//! record holds is the core's business (`group::records`); here it is bytes under a key.

use rusqlite::{OptionalExtension, params};
use zeroize::Zeroizing;

use crate::error::Result;
use crate::model::MlsRecordKey;

use super::Store;

impl Store {
    pub fn mls_record(&self, key: &MlsRecordKey) -> Result<Option<Zeroizing<Vec<u8>>>> {
        Ok(self
            .lock()
            .prepare_cached(
                "SELECT value FROM mls_records WHERE group_id = ?1 AND kind = ?2 AND part = ?3",
            )?
            .query_row(params![key.group_id, key.kind, key.part], |row| {
                row.get(0).map(Zeroizing::new)
            })
            .optional()?)
    }

    /// The `part` of every record of one kind a group has.
    pub fn mls_record_parts(&self, group_id: &[u8], kind: u8) -> Result<Vec<Vec<u8>>> {
        let conn = self.lock();
        let mut stmt = conn.prepare_cached(
            "SELECT part FROM mls_records WHERE group_id = ?1 AND kind = ?2 ORDER BY part",
        )?;
        let parts = stmt
            .query_map(params![group_id, kind], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(parts)
    }

    /// What one MLS operation changed, all of it or none. `None`: the record goes.
    pub fn write_mls_records<V: AsRef<[u8]>>(
        &self,
        changes: &[(MlsRecordKey, Option<V>)],
    ) -> Result<()> {
        if changes.is_empty() {
            return Ok(());
        }
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        {
            let mut put = tx.prepare_cached(
                "INSERT INTO mls_records (group_id, kind, part, value) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(group_id, kind, part) DO UPDATE SET value = excluded.value",
            )?;
            let mut delete = tx.prepare_cached(
                "DELETE FROM mls_records WHERE group_id = ?1 AND kind = ?2 AND part = ?3",
            )?;
            for (key, value) in changes {
                match value {
                    Some(value) => {
                        put.execute(params![key.group_id, key.kind, key.part, value.as_ref()])?
                    }
                    None => delete.execute(params![key.group_id, key.kind, key.part])?,
                };
            }
        }
        tx.commit()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(group: u8, kind: u8, part: &[u8]) -> MlsRecordKey {
        MlsRecordKey {
            group_id: vec![group],
            kind,
            part: part.to_vec(),
        }
    }

    fn read(store: &Store, key: &MlsRecordKey) -> Option<Vec<u8>> {
        store.mls_record(key).unwrap().map(|v| v.to_vec())
    }

    /// Mutations: leave `group_id`, `kind` or `part` out of a WHERE; ignore a conflict instead of
    /// updating.
    #[test]
    fn a_record_is_found_by_its_whole_key() {
        let store = Store::open_in_memory(&[7; crate::KEY_LEN]).unwrap();
        let keys = [
            key(1, 1, b"a"),
            key(1, 1, b"b"),
            key(1, 2, b"a"),
            key(2, 1, b"a"),
        ];
        let changes: Vec<_> = (0u8..)
            .zip(&keys)
            .map(|(n, k)| (k.clone(), Some([n])))
            .collect();
        store.write_mls_records(&changes).unwrap();
        for (n, k) in (0u8..).zip(&keys) {
            assert_eq!(read(&store, k), Some(vec![n]));
        }
        assert_eq!(store.mls_record_parts(&[1], 1).unwrap(), [b"a", b"b"]);

        store
            .write_mls_records(&[(keys[0].clone(), None::<[u8; 1]>)])
            .unwrap();
        assert_eq!(store.mls_record_parts(&[1], 1).unwrap(), [b"b"]);
        store
            .write_mls_records(&[(keys[1].clone(), Some([9]))])
            .unwrap();
        assert_eq!(read(&store, &keys[0]), None);
        assert_eq!(read(&store, &keys[1]), Some(vec![9]));
        assert_eq!(read(&store, &keys[2]), Some(vec![2]));
        assert_eq!(read(&store, &keys[3]), Some(vec![3]));
    }

    /// Mutation: write each change on its own — the first one stays.
    #[test]
    fn an_operation_that_cannot_be_written_whole_leaves_nothing() {
        let store = Store::open_in_memory(&[7; crate::KEY_LEN]).unwrap();
        store
            .lock()
            .execute_batch(
                "CREATE TRIGGER full BEFORE INSERT ON mls_records WHEN new.kind = 2
                 BEGIN SELECT RAISE(ABORT, 'full'); END;",
            )
            .unwrap();
        let changes = [(key(1, 1, b""), Some([1])), (key(1, 2, b""), Some([2]))];
        assert!(store.write_mls_records(&changes).is_err());
        assert_eq!(read(&store, &changes[0].0), None);
    }
}
