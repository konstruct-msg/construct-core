use super::*;
use crate::history::file_import::{FileImportError, FileImportSummary, FileTranscriptImport};
use crate::history::records::{self, MessageBody, MessageRecord};
use construct_store::{
    CallRecord, Chat, Contact, Message, PeerDevice, Reaction, Store, delivery, payload,
};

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
        Self::with_media(rows, None)
    }

    fn with_media(rows: &[(u8, Vec<u8>)], media: Option<&[u8]>) -> Self {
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
        if let Some(bytes) = media {
            sender
                .begin_media(
                    "00000000-0000-4000-8000-000000000078",
                    "image/jpeg",
                    bytes.len() as u64,
                    &mut file,
                )
                .unwrap();
            sender.push_media(bytes, &mut file).unwrap();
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
        let mut reader = FileTranscriptImport::new(USER, fingerprint, 12_345);
        let outcome = (|| {
            let mut at = 0;
            while at < input.len() {
                let need = reader.need()?;
                assert_ne!(need, 0, "input followed the protocol EOF");
                let end = (at + need).min(input.len());
                let step = reader.feed(store, &input[at..end])?;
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

/// The caller reads at most `need()` bytes at a time, so one transaction never holds more than
/// one chunk. A longer block is refused at the header, and among the chunks too, where the
/// receiver alone would read on.
#[test]
fn a_block_of_exactly_need_bytes_is_accepted_and_one_more_is_refused() {
    let transfer = Transfer::new(&[(record_type::MESSAGE, record("one", PEER))]);
    let known = transfer.old.peer().known();
    let fingerprint =
        crate::history::discovery::qr_fingerprint(&known.identity_public, &known.hybrid_public);
    let store = store();
    let refused = |import: &mut FileTranscriptImport, block: &[u8]| {
        assert!(matches!(
            import.feed(&store, block),
            Err(FileImportError::History(HistoryFailure::Malformed))
        ));
        assert_eq!(store.message_count().unwrap(), 0);
    };

    let mut import = FileTranscriptImport::new(USER, fingerprint, 12_345);
    let header = import.need().unwrap();
    refused(&mut import, &transfer.file[..header + 1]);

    let mut import = FileTranscriptImport::new(USER, fingerprint, 12_345);
    import.feed(&store, &transfer.file[..header]).unwrap();
    import.accept_source(&transfer.new, &known).unwrap();
    let need = import.need().unwrap();
    refused(&mut import, &transfer.file[header..header + need + 1]);
}

/// A message whose body is a case from a later version is counted, and the rest still lands.
#[test]
fn a_record_from_a_later_version_is_counted_as_skipped() {
    let mut future = MessageRecord {
        id: "future".into(),
        from_user_id: PEER.to_vec(),
        to_user_id: USER.to_vec(),
        ..Default::default()
    }
    .encode();
    future.extend([0x8a, 0x01, 0]); // field 17, empty
    let transfer = Transfer::new(&[
        (record_type::MESSAGE, future),
        (record_type::MESSAGE, record("known", PEER)),
    ]);
    let store = store();
    let (summary, outcome) = transfer.import(&store, &transfer.file);
    outcome.unwrap();
    assert_eq!((summary.records_skipped, summary.messages_added), (1, 1));
}

/// Every batch adds to the running summary. Assigning instead of adding keeps only the last
/// batch's counts, and an import of several frames then under-reports what it wrote.
#[test]
fn the_summary_accumulates_every_batch_not_only_the_last() {
    let rows: Vec<_> = (0..3)
        .map(|i| {
            (
                record_type::MESSAGE,
                record(&format!("accumulated-{i}"), PEER),
            )
        })
        .collect();
    let transfer = Transfer::new(&rows);
    let store = store();
    let (summary, outcome) = transfer.import(&store, &transfer.file);
    outcome.unwrap();
    assert_eq!(summary.messages_added, 3);
    assert_eq!(summary.messages_kept, 0);
    assert_eq!(store.message_count().unwrap(), 3);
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
    assert_eq!((progress.messages_added, progress.messages_kept), (1, 1));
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
    assert_eq!((replay.messages_added, replay.messages_kept), (0, 2));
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
fn a_file_merges_contacts_and_routes_messages_to_local_chats() {
    let store = store();
    let peer = records::dashed(&PEER).unwrap();
    let other = records::dashed(&OTHER_PEER).unwrap();
    store
        .upsert_contact(&Contact {
            id: peer.clone(),
            display_name: construct_rules::contacts::names::generated(&peer),
            local_alias: Some("my local alias".into()),
            is_blocked: true,
            known_identity_key: Some(vec![4; 32]),
            ..Default::default()
        })
        .unwrap();
    let contact = records::ContactRecord {
        user_id: PEER.to_vec(),
        display_name: "Shared name".into(),
        local_alias: "Alias on iPhone".into(),
        is_contact: true,
        ..Default::default()
    };
    let chat_record = records::ChatRecord {
        other_user_id: PEER.to_vec(),
        is_pinned: true,
        ..Default::default()
    };
    let transfer = Transfer::new(&[
        (record_type::CONTACT, contact.encode()),
        (record_type::CHAT, chat_record.encode()),
        (record_type::MESSAGE, record("known-chat", PEER)),
        (record_type::MESSAGE, record("new-chat", OTHER_PEER)),
    ]);
    let (summary, result) = transfer.import(&store, &transfer.file);
    result.unwrap();
    assert_eq!(summary.messages_added, 2);
    let held = store.contact(&peer).unwrap().unwrap();
    assert_eq!(held.display_name, "Shared name");
    assert_eq!(held.local_alias.as_deref(), Some("my local alias"));
    assert!(held.is_blocked && held.is_contact);
    assert_eq!(held.added_at, Some(12_345), "the file names no time");
    assert_eq!(held.known_identity_key, Some(vec![4; 32]));
    let chat = store.chat_for_peer(&peer).unwrap().unwrap();
    assert_eq!(chat.id, CHAT);
    assert!(chat.is_pinned);
    assert_eq!(chat.unread_count, 7);
    let new_chat = store.chat_for_peer(&other).unwrap().unwrap();
    assert_ne!(new_chat.id, other, "the receiver owns the chat id");
    assert!(store.contact(&other).unwrap().is_some());
    assert_eq!(
        store.message("new-chat").unwrap().unwrap().chat_id,
        new_chat.id
    );

    let (replay, result) = transfer.import(&store, &transfer.file);
    result.unwrap();
    assert_eq!((replay.messages_added, replay.messages_kept), (0, 2));
    assert_eq!(store.chats().unwrap().len(), 2);
    assert_eq!(store.chat_for_peer(&other).unwrap(), Some(new_chat));

    let unrelated = [5; 16];
    let duplicate = Transfer::new(&[(record_type::MESSAGE, record("known-chat", unrelated))]);
    let (progress, result) = duplicate.import(&store, &duplicate.file);
    result.unwrap();
    assert_eq!((progress.messages_added, progress.messages_kept), (0, 1));
    let unrelated = records::dashed(&unrelated).unwrap();
    assert!(store.chat_for_peer(&unrelated).unwrap().is_none());
    assert!(store.contact(&unrelated).unwrap().is_none());
}

#[test]
fn reactions_only_land_for_existing_messages_and_never_replace_local_reactions() {
    let store = store();
    let reactor = records::dashed(&PEER).unwrap();
    store
        .insert_message(
            &Message {
                id: "LEGACY-UPPERCASE".into(),
                chat_id: CHAT.into(),
                order_key: "live".into(),
                ..Default::default()
            },
            None,
        )
        .unwrap();
    let held = Reaction {
        target_message_id: "legacy-uppercase".into(),
        reactor_user_id: reactor,
        emoji: "⭐".into(),
        timestamp_ms: 30,
        received_at: Some(31),
    };
    store.upsert_reaction(&held).unwrap();

    let reaction = |target: &str, author: [u8; 16]| {
        (
            record_type::REACTION,
            records::ReactionRecord {
                target_message_id: target.into(),
                reactor_user_id: author.to_vec(),
                emoji: "👍".into(),
                timestamp_ms: 50,
            }
            .encode(),
        )
    };
    let transfer = Transfer::new(&[
        (record_type::MESSAGE, record("from-file", PEER)),
        reaction("LEGACY-UPPERCASE", PEER),
        reaction("LEGACY-UPPERCASE", USER),
        reaction("from-file", USER),
        reaction("not-in-the-transcript", USER),
    ]);

    let (summary, outcome) = transfer.import(&store, &transfer.file);
    outcome.unwrap();
    assert_eq!((summary.messages_added, summary.messages_kept), (1, 0));
    assert_eq!(
        (
            summary.reactions_added,
            summary.reactions_kept,
            summary.reactions_missing_message
        ),
        (2, 1, 1)
    );
    let legacy = store.reactions("legacy-uppercase").unwrap();
    assert_eq!(legacy.len(), 2);
    assert_eq!(
        legacy[0], held,
        "a newer timestamp cannot replace a local reaction"
    );
    assert_eq!(legacy[1].reactor_user_id, records::dashed(&USER).unwrap());
    let imported = store.reactions("from-file").unwrap();
    assert_eq!(imported.len(), 1);
    assert_eq!(imported[0].emoji, "👍");
    assert_eq!(imported[0].received_at, Some(12_345));
    assert!(store.reactions("not-in-the-transcript").unwrap().is_empty());

    let (replayed, outcome) = transfer.import(&store, &transfer.file);
    outcome.unwrap();
    assert_eq!((replayed.messages_added, replayed.messages_kept), (0, 1));
    assert_eq!(
        (
            replayed.reactions_added,
            replayed.reactions_kept,
            replayed.reactions_missing_message
        ),
        (0, 3, 1)
    );
    assert_eq!(store.reactions("legacy-uppercase").unwrap(), legacy);
    assert_eq!(store.reactions("from-file").unwrap(), imported);
    assert_eq!(store.all_reactions().unwrap().len(), 3);
}

#[test]
fn calls_are_additive_and_device_hints_cannot_seed_routing() {
    let store = store();
    let peer = records::dashed(&PEER).unwrap();
    store
        .upsert_contact(&Contact {
            id: peer.clone(),
            display_name: "Local name".into(),
            ..Default::default()
        })
        .unwrap();
    let held_call = CallRecord {
        id: "LOCAL-CALL".into(),
        peer_user_id: peer.clone(),
        peer_name: "Kept name".into(),
        direction: 1,
        status: 1,
        started_at: Some(2_000),
        ..Default::default()
    };
    store.upsert_call(&held_call).unwrap();

    let key = vec![23; 32];
    let id = crate::device_id::derive_device_id(&key);
    let held_device = PeerDevice {
        device_id: id.clone(),
        account_id: peer.clone(),
        identity_key: key.clone(),
        first_seen_at: 77,
    };
    store.record_peer_device(&held_device).unwrap();
    let new_key = vec![24; 32];
    let new_id = crate::device_id::derive_device_id(&new_key);
    let short_key = vec![25; 31];
    let short_id = crate::device_id::derive_device_id(&short_key);
    let hint = |account: [u8; 16], device_id: &str, identity: &[u8]| {
        (
            record_type::PEER_DEVICE,
            records::PeerDeviceRecord {
                account_id: account.to_vec(),
                device_id: device_id.into(),
                identity_key: identity.to_vec(),
                first_seen_at_unix: 5,
            }
            .encode(),
        )
    };
    let call = |id: &str, account: [u8; 16]| {
        (
            record_type::CALL,
            records::CallRecord {
                id: id.into(),
                peer_user_id: account.to_vec(),
                is_outgoing: true,
                started_at_unix: 7,
                duration_seconds: 9,
                ..Default::default()
            }
            .encode(),
        )
    };
    let transfer = Transfer::new(&[
        hint(PEER, &id, &key),
        hint(OTHER_PEER, &id, &key),
        hint(PEER, &new_id, &new_key),
        hint(PEER, &id, &new_key),
        hint(PEER, &short_id, &short_key),
        call("local-call", OTHER_PEER),
        call("from-file-call", PEER),
    ]);

    let (summary, outcome) = transfer.import(&store, &transfer.file);
    outcome.unwrap();
    assert_eq!((summary.calls_added, summary.calls_kept), (1, 1));
    assert_eq!(
        (
            summary.device_hints_matched,
            summary.device_hints_unmatched,
            summary.device_hints_invalid
        ),
        (1, 2, 2)
    );
    let calls = store.calls(10).unwrap();
    assert_eq!(calls.len(), 2);
    assert_eq!(
        calls[1], held_call,
        "the locally recorded outcome and peer win"
    );
    let imported = &calls[0];
    assert_eq!(imported.id, "from-file-call");
    assert_eq!(imported.peer_user_id, peer);
    assert_eq!(imported.peer_name, "Local name");
    assert_eq!(
        (imported.started_at, imported.ended_at),
        (Some(7_000), Some(16_000))
    );
    assert_eq!(
        store.all_peer_devices().unwrap().as_slice(),
        std::slice::from_ref(&held_device)
    );
    assert!(store.peer_device(&new_id).unwrap().is_none());
    assert!(
        store
            .peer_devices(&records::dashed(&OTHER_PEER).unwrap())
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        store.message_count().unwrap(),
        0,
        "not a transcript projection yet"
    );

    let (replay, outcome) = transfer.import(&store, &transfer.file);
    outcome.unwrap();
    assert_eq!((replay.calls_added, replay.calls_kept), (0, 2));
    assert_eq!(
        (
            replay.device_hints_matched,
            replay.device_hints_unmatched,
            replay.device_hints_invalid
        ),
        (1, 2, 2)
    );
    assert_eq!(store.calls(10).unwrap(), calls);
    assert_eq!(store.all_peer_devices().unwrap(), [held_device]);
}

#[test]
fn an_unimplemented_record_never_counts_as_a_successful_import() {
    let chat_record = records::ChatRecord {
        other_user_id: OTHER_PEER.to_vec(),
        is_pinned: true,
        ..Default::default()
    };
    // Counted while decoding, before the blob refuses the batch: that count must go too.
    let invalid_hint = records::PeerDeviceRecord {
        account_id: PEER.to_vec(),
        ..Default::default()
    };
    let transfer = Transfer::with_media(
        &[
            (record_type::CHAT, chat_record.encode()),
            (record_type::PEER_DEVICE, invalid_hint.encode()),
            (record_type::MESSAGE, record("must-not-land", OTHER_PEER)),
        ],
        Some(b"fixture media"),
    );
    let store = store();
    let (summary, result) = transfer.import(&store, &transfer.file);
    assert!(matches!(
        result,
        Err(FileImportError::UnsupportedRecord(record_type::MEDIA_BLOB))
    ));
    assert_eq!(summary, FileImportSummary::default());
    assert_eq!(store.message_count().unwrap(), 0);
    assert!(
        store
            .chat_for_peer(&records::dashed(&OTHER_PEER).unwrap())
            .unwrap()
            .is_none()
    );
}
