use super::*;
use crate::history::file_import::{FileImportError, FileImportSummary, FileMessageImport};
use crate::history::records::{self, MessageBody, MessageRecord};
use construct_store::{Chat, Contact, Message, Store, delivery, payload};

const PEER: [u8; 16] = [2; 16];
const OTHER_PEER: [u8; 16] = [3; 16];
const CHAT: &str = "history-test-chat";

fn record(id: &str, peer: [u8; 16]) -> Vec<u8> {
    MessageRecord {
        id: id.into(),
        from_user_id: peer.to_vec(),
        to_user_id: USER.to_vec(),
        timestamp_unix_ms: 10,
        body: Some(MessageBody::Content(records::text_content("from file"))),
        ..Default::default()
    }
    .encode()
}

fn store() -> Store {
    let store = Store::open_in_memory(&[17; 32]).unwrap();
    let peer = records::dashed(&PEER).unwrap();
    store
        .insert_contact(&Contact {
            id: peer.clone(),
            ..Default::default()
        })
        .unwrap();
    store
        .insert_chat(&Chat {
            id: CHAT.into(),
            peer_id: peer,
            unread_count: 7,
            ..Default::default()
        })
        .unwrap();
    store
}

struct Transfer {
    old: TestDevice,
    new: TestDevice,
    file: Vec<u8>,
}

impl Transfer {
    fn new(rows: &[(u8, Vec<u8>)]) -> Self {
        let old = TestDevice::new(1);
        let new = TestDevice::new(7);
        let mut sender = Sender::file(&old, USER, &new.peer()).unwrap();
        let mut file = sender.first_frame().to_vec();
        sender
            .push_record(
                record_type::MANIFEST,
                &manifest(sender.snapshot_id(), 3),
                &mut file,
            )
            .unwrap();
        for (kind, row) in rows {
            sender.push_record(*kind, row, &mut file).unwrap();
        }
        sender.finish(&mut file).unwrap();
        Self { old, new, file }
    }

    fn import(
        &self,
        store: &Store,
        input: &[u8],
    ) -> (FileImportSummary, Result<(), FileImportError>) {
        let known = self.old.peer().known();
        let fingerprint =
            crate::history::discovery::qr_fingerprint(&known.identity_public, &known.hybrid_public);
        self.import_with_pin(store, input, fingerprint)
    }

    fn import_with_pin(
        &self,
        store: &Store,
        input: &[u8],
        fingerprint: [u8; 32],
    ) -> (FileImportSummary, Result<(), FileImportError>) {
        let known = self.old.peer().known();
        let mut reader = FileMessageImport::new(store, USER, fingerprint);
        let outcome = (|| {
            let mut at = 0;
            while at < input.len() {
                let need = reader.need()?;
                assert_ne!(need, 0, "input followed the protocol EOF");
                let end = (at + need).min(input.len());
                let step = reader.feed(&input[at..end])?;
                at = end;
                if let Status::AwaitKeys { sender_device_id } = step {
                    assert_eq!(
                        sender_device_id,
                        device_id_raw(&self.old.identity_public().unwrap())
                    );
                    reader.accept_source(&self.new, &known)?;
                }
            }
            reader.end_of_input()
        })();
        assert!(matches!(reader.need(), Err(FileImportError::Stopped)));
        (reader.summary(), outcome)
    }
}

#[test]
fn the_store_receives_no_messages_when_the_offer_pin_differs() {
    let transfer = Transfer::new(&[(record_type::MESSAGE, record("must-not-land", PEER))]);
    let known = transfer.old.peer().known();
    let mut wrong =
        crate::history::discovery::qr_fingerprint(&known.identity_public, &known.hybrid_public);
    wrong[0] ^= 1;
    let store = store();
    let (summary, result) = transfer.import_with_pin(&store, &transfer.file, wrong);
    assert!(matches!(
        result,
        Err(FileImportError::History(HistoryFailure::QrPinMismatch))
    ));
    assert_eq!(summary, FileImportSummary::default());
    assert_eq!(store.message_count().unwrap(), 0);
}

#[test]
fn an_interrupted_file_keeps_its_verified_messages_and_replay_is_additive() {
    let transfer = Transfer::new(&[
        (record_type::MESSAGE, record("same-message", PEER)),
        (record_type::MESSAGE, record("new-message", PEER)),
    ]);
    let store = store();
    let live_message = Message {
        id: "same-message".into(),
        chat_id: CHAT.into(),
        from_user_id: records::dashed(&PEER).unwrap(),
        to_user_id: records::dashed(&USER).unwrap(),
        body: payload::encode(payload::kind::TEXT, b"already held"),
        timestamp: 15,
        order_key: "live-order".into(),
        delivery_status: delivery::DELIVERED,
        ..Default::default()
    };
    store.insert_message(&live_message, None).unwrap();

    let incomplete = &transfer.file[..transfer.file.len() - channel::EOF.len()];
    let (progress, result) = transfer.import(&store, incomplete);
    assert!(matches!(
        result,
        Err(FileImportError::History(HistoryFailure::Truncated))
    ));
    assert_eq!((progress.inserted, progress.kept), (1, 1));
    let imported = store.message("new-message").unwrap().unwrap();
    assert_eq!(imported.chat_id, CHAT);
    assert_eq!(
        imported.body,
        payload::encode(
            payload::kind::MESSAGE_CONTENT,
            &records::text_content("from file"),
        )
    );
    assert_eq!(
        store.message(&live_message.id).unwrap(),
        Some(live_message.clone())
    );

    let (replay, result) = transfer.import(&store, &transfer.file);
    result.unwrap();
    assert_eq!((replay.inserted, replay.kept), (0, 2));
    assert_eq!(store.message_count().unwrap(), 2);
    assert_eq!(store.message("new-message").unwrap(), Some(imported));
    assert_eq!(store.message(&live_message.id).unwrap(), Some(live_message));
    assert_eq!(
        store
            .chat_for_peer(&records::dashed(&PEER).unwrap())
            .unwrap()
            .unwrap()
            .unread_count,
        7
    );
}

#[test]
fn a_batch_for_a_missing_chat_does_not_write_any_of_its_messages() {
    let transfer = Transfer::new(&[
        (record_type::MESSAGE, record("known-chat", PEER)),
        (record_type::MESSAGE, record("missing-chat", OTHER_PEER)),
    ]);
    let store = store();
    let (summary, result) = transfer.import(&store, &transfer.file);
    assert!(matches!(result, Err(FileImportError::MissingChat)));
    assert_eq!(summary, FileImportSummary::default());
    assert_eq!(store.message_count().unwrap(), 0);
}

#[test]
fn an_unimplemented_record_never_counts_as_a_successful_import() {
    let chat_record = records::ChatRecord {
        other_user_id: PEER.to_vec(),
        is_pinned: true,
        ..Default::default()
    };
    let transfer = Transfer::new(&[
        (record_type::CHAT, chat_record.encode()),
        (record_type::MESSAGE, record("must-not-land", PEER)),
    ]);
    let store = store();
    let (summary, result) = transfer.import(&store, &transfer.file);
    assert!(matches!(
        result,
        Err(FileImportError::UnsupportedRecord(record_type::CHAT))
    ));
    assert_eq!(summary, FileImportSummary::default());
    assert_eq!(store.message_count().unwrap(), 0);
}
