//! A store file written before a SQLCipher upgrade opens after it, with everything it held.
//!
//! `fixtures/sqlcipher_4_5_7` was written by store 0.34.0 (rusqlite 0.32, SQLCipher 4.5.7, SQLite
//! 3.45.3, schema 15): messages m000…m109 without m050. A reader held the checkpoint back, so the
//! last ten are in the `-wal` alone, as after a process the system killed.

use std::path::{Path, PathBuf};

use construct_store::{Message, Store, StoreError};

const KEY: [u8; 32] = [7; 32];

fn message(n: u32) -> Message {
    Message {
        id: format!("m{n:03}"),
        chat_id: "c1".into(),
        from_user_id: "a".into(),
        to_user_id: "b".into(),
        timestamp: i64::from(n),
        order_key: format!("k{n:03}"),
        body: vec![n as u8; 700],
        ..Default::default()
    }
}

fn old_file(dir: &Path) -> PathBuf {
    let from = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/sqlcipher_4_5_7");
    for name in ["store.db", "store.db-wal"] {
        std::fs::copy(from.join(name), dir.join(name)).unwrap();
    }
    dir.join("store.db")
}

/// Every message is there with its body and in its order, and the search finds its text.
fn assert_holds(store: &Store, expected: &[u32]) {
    let held = store.messages_before("c1", None, 1_000).unwrap();
    let held: Vec<(String, Vec<u8>)> = held.into_iter().map(|m| (m.id, m.body)).collect();
    let expected_rows: Vec<(String, Vec<u8>)> = expected
        .iter()
        .map(|n| (message(*n).id, message(*n).body))
        .collect();
    assert_eq!(held, expected_rows);
    for n in expected {
        let found = store.search(&format!("number {n:03}"), 10).unwrap();
        assert_eq!(found.len(), 1, "text of m{n:03}");
    }
    assert!(store.search("number 050", 10).unwrap().is_empty());
}

/// Mutations: do not copy the `-wal` — the last ten are gone; `PRAGMA cipher_page_size = 8192`
/// after the key — the file does not open.
#[test]
fn a_file_written_by_sqlcipher_4_5_7_opens_and_goes_on() {
    let dir = tempfile::tempdir().unwrap();
    let path = old_file(dir.path());
    let mut expected: Vec<u32> = (0..110).filter(|n| *n != 50).collect();

    let store = Store::open(&path, &KEY).unwrap();
    assert_eq!(store.contact("peer").unwrap().unwrap().display_name, "Bob");
    assert_holds(&store, &expected);

    store
        .insert_message(&message(110), Some("письмо number 110"))
        .unwrap();
    store.delete_message("m000").unwrap();
    drop(store);
    expected.remove(0);
    expected.push(110);

    assert_holds(&Store::open(&path, &KEY).unwrap(), &expected);

    // Every page authenticates, and SQLite finds the tables and indexes sound.
    let conn = rusqlite::Connection::open(&path).unwrap();
    let key: String = KEY.iter().map(|b| format!("{b:02x}")).collect();
    conn.execute_batch(&format!("PRAGMA key = \"x'{key}'\";"))
        .unwrap();
    let mut pages = conn.prepare("PRAGMA cipher_integrity_check").unwrap();
    assert!(pages.query([]).unwrap().next().unwrap().is_none());
    let sound: String = conn
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .unwrap();
    assert_eq!(sound, "ok");
}

#[test]
fn a_file_written_by_sqlcipher_4_5_7_refuses_another_key() {
    let dir = tempfile::tempdir().unwrap();
    let path = old_file(dir.path());
    assert!(matches!(
        Store::open(&path, &[8; 32]),
        Err(StoreError::WrongKey)
    ));
    assert_eq!(
        Store::open(&path, &KEY).unwrap().message_count().unwrap(),
        109
    );
}
