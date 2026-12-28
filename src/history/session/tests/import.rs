use super::*;
use crate::crypto::device_certificate::{self, LinkEvidence};
use crate::device_link_qr::CheckCode;
use crate::history::discovery::qr_fingerprint;
use crate::history::import::{Import, ImportError, ImportSummary};
use crate::history::media_place::MediaPlace;
use crate::history::records::{self, MessageBody, MessageRecord};
use crate::history::trust::{self, Checked};
use crate::protobuf_wire::FieldWriter;
use construct_store::sealed_file::{SealError, SealedReader, media_context};
use construct_store::{CallRecord, Chat, Contact, Message, Reaction, Store, delivery, payload};

pub(super) const PEER: [u8; 16] = [2; 16];
pub(super) const OTHER_PEER: [u8; 16] = [3; 16];
pub(super) const CHAT: &str = "history-test-chat";
pub(super) const MEDIA: &str = "00000000-0000-4000-8000-000000000078";
pub(super) const MEDIA_KEY: [u8; 32] = [9; 32];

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

/// A photo with a caption, from the peer.
pub(super) fn photo(id: &str, media_id: &str) -> Vec<u8> {
    let mut media = FieldWriter::default();
    media.bytes(6, b"image/jpeg");
    media.bytes(11, "a caption".as_bytes());
    media.bytes(13, media_id.as_bytes());
    let mut content = FieldWriter::default();
    content.always_bytes(2, &media.out);
    MessageRecord {
        id: id.into(),
        from_user_id: PEER.to_vec(),
        to_user_id: USER.to_vec(),
        timestamp_unix_ms: 20,
        body: Some(MessageBody::Content(content.out)),
        ..Default::default()
    }
    .encode()
}

pub(super) fn store() -> Store {
    seeded(Store::open_in_memory(&[17; 32]).unwrap())
}

pub(super) fn seeded(store: Store) -> Store {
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

/// A device as the directory lists it: its keys, bound together, and a certificate if `signer`
/// linked it.
pub(super) struct Listed {
    pub(super) id: String,
    identity: [u8; 32],
    verifying: Vec<u8>,
    hybrid: Vec<u8>,
    binding: Vec<u8>,
    certificate: Option<Vec<u8>>,
}

impl Listed {
    pub(super) fn new(device: &TestDevice, signer: Option<&TestDevice>) -> Self {
        use crate::crypto::handshake::signing::build_hybrid_identity_bind_message;
        use ed25519_dalek::Signer;
        let identity = device.identity_public().unwrap();
        let signing = ed25519_dalek::SigningKey::from_bytes(&identity);
        let hybrid = device.hybrid_public.clone();
        let mut listed = Self {
            id: hex::encode(device_id_raw(&identity)),
            identity,
            verifying: signing.verifying_key().to_bytes().to_vec(),
            binding: signing
                .sign(&build_hybrid_identity_bind_message(&hybrid))
                .to_bytes()
                .to_vec(),
            hybrid,
            certificate: None,
        };
        listed.certificate = signer.map(|signer| {
            device_certificate::issue(
                &signer.identity_public().unwrap(),
                &signer.hybrid_public,
                &listed.view().keys,
                &LinkEvidence::QrFingerprint(&fingerprint(device)),
                1,
                |message| signer.sign_hybrid(message).ok(),
            )
            .unwrap()
        });
        listed
    }

    pub(super) fn view(&self) -> OfferedDevice<'_> {
        OfferedDevice {
            device_id: &self.id,
            keys: device_certificate::DeviceKeys {
                identity_public: &self.identity,
                verifying_key: &self.verifying,
                hybrid_public: &self.hybrid,
                hybrid_binding: &self.binding,
            },
            certificate: self.certificate.as_deref(),
        }
    }
}

pub(super) fn fingerprint(device: &TestDevice) -> [u8; 32] {
    qr_fingerprint(&device.identity_public().unwrap(), &device.hybrid_public)
}

/// The manifest of a stream that announces `media_bytes` of media.
fn announcing(snapshot_id: [u8; 16], phase: u8, media_bytes: u64) -> Vec<u8> {
    let mut m = FieldWriter::default();
    m.varint(12, media_bytes);
    [manifest(snapshot_id, phase), m.out].concat()
}

/// What travels: records, then blobs.
#[derive(Default)]
struct Cargo<'a> {
    rows: &'a [(u8, Vec<u8>)],
    media: &'a [(&'a str, &'a [u8])],
}

impl Cargo<'_> {
    fn write(&self, sender: &mut Sender, phase: u8) -> Vec<u8> {
        let total = self.media.iter().map(|(_, b)| b.len() as u64).sum();
        let mut out = Vec::new();
        let manifest = announcing(sender.snapshot_id(), phase, total);
        sender
            .push_record(record_type::MANIFEST, &manifest, &mut out)
            .unwrap();
        for (kind, row) in self.rows {
            sender.push_record(*kind, row, &mut out).unwrap();
        }
        for (id, bytes) in self.media {
            sender
                .begin_media(id, "image/jpeg", bytes.len() as u64, &mut out)
                .unwrap();
            sender.push_media(bytes, &mut out).unwrap();
        }
        sender.finish(&mut out).unwrap();
        out
    }
}

struct Transfer {
    old: TestDevice,
    new: TestDevice,
    file: Vec<u8>,
}

impl Transfer {
    fn new(rows: &[(u8, Vec<u8>)]) -> Self {
        Self::carrying(Cargo { rows, media: &[] })
    }

    fn carrying(cargo: Cargo<'_>) -> Self {
        let old = TestDevice::new(1);
        let new = TestDevice::new(7);
        let mut sender = Sender::file(&old, USER, &new.peer()).unwrap();
        let mut file = sender.first_frame().to_vec();
        file.extend(cargo.write(&mut sender, 3));
        Self { old, new, file }
    }

    fn start(&self, held: Pins) -> Import {
        Import::new(Source::File, USER, held, place(), 12_345)
    }

    fn import(&self, store: &Store, input: &[u8]) -> (ImportSummary, Result<(), ImportError>) {
        self.import_with_pin(store, input, Pins::Devices(vec![fingerprint(&self.old)]))
    }

    fn import_with_pin(
        &self,
        store: &Store,
        input: &[u8],
        held: Pins,
    ) -> (ImportSummary, Result<(), ImportError>) {
        let (import, outcome) = self.run(store, input, held);
        (import.summary().clone(), outcome)
    }

    fn run(&self, store: &Store, input: &[u8], held: Pins) -> (Import, Result<(), ImportError>) {
        let mut import = self.start(held);
        let account = [Listed::new(&self.old, None), Listed::new(&self.new, None)];
        let outcome = (|| {
            let mut at = 0;
            while at < input.len() {
                let need = import.need()?;
                assert_ne!(need, 0, "input followed the protocol EOF");
                let end = (at + need).min(input.len());
                let step = import.feed(store, &input[at..end])?;
                at = end;
                if let Status::AwaitKeys { sender_device_id } = step {
                    assert_eq!(hex::encode(sender_device_id), account[0].id);
                    let account: Vec<_> = account.iter().map(Listed::view).collect();
                    assert_eq!(import.accept_sender(&self.new, &account)?, None);
                }
            }
            import.end_of_input()
        })();
        assert!(matches!(import.need(), Err(ImportError::Stopped)));
        (import, outcome)
    }
}

pub(super) fn place() -> MediaPlace {
    MediaPlace::new(&MEDIA_KEY, None).unwrap()
}

/// The caller reads at most `need()` bytes at a time, so one transaction never holds more than
/// one chunk. A longer block is refused at the header, and among the chunks too, where the
/// receiver alone would read on.
#[test]
fn a_block_of_exactly_need_bytes_is_accepted_and_one_more_is_refused() {
    let transfer = Transfer::new(&[(record_type::MESSAGE, record("one", PEER))]);
    let start = || transfer.start(Pins::Devices(vec![fingerprint(&transfer.old)]));
    let store = store();
    let refused = |import: &mut Import, block: &[u8]| {
        assert!(matches!(
            import.feed(&store, block),
            Err(ImportError::History(HistoryFailure::Malformed))
        ));
        assert_eq!(store.message_count().unwrap(), 0);
    };

    let mut import = start();
    let header = import.need().unwrap();
    refused(&mut import, &transfer.file[..header + 1]);

    let mut import = start();
    import.feed(&store, &transfer.file[..header]).unwrap();
    let sender = Listed::new(&transfer.old, None);
    import
        .accept_sender(&transfer.new, &[sender.view()])
        .unwrap();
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
    future.extend([0x92, 0x01, 0]); // field 18, empty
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
    let mut wrong = fingerprint(&transfer.old);
    wrong[0] ^= 1;
    let store = store();
    let (summary, result) =
        transfer.import_with_pin(&store, &transfer.file, Pins::Devices(vec![wrong]));
    assert!(matches!(
        result,
        Err(ImportError::History(HistoryFailure::QrPinMismatch))
    ));
    assert_eq!(summary, ImportSummary::default());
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
        Err(ImportError::History(HistoryFailure::Truncated))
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

/// A call lands in the log and in the conversation, under the receiver's name for the peer; one
/// this device logged itself stays as it is. A device hint writes nothing: it would become the set
/// of devices to send to.
#[test]
fn calls_land_in_the_log_and_the_conversation_and_device_hints_nowhere() {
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

    let key = vec![24; 32];
    let hint = records::PeerDeviceRecord {
        account_id: PEER.to_vec(),
        device_id: crate::device_id::derive_device_id(&key),
        identity_key: key,
        first_seen_at_unix: 5,
    };
    let call = |id: &str, account: [u8; 16], outgoing: bool| {
        (
            record_type::CALL,
            records::CallRecord {
                id: id.into(),
                peer_user_id: account.to_vec(),
                is_outgoing: outgoing,
                started_at_unix: 7,
                duration_seconds: 9,
                ..Default::default()
            }
            .encode(),
        )
    };
    let transfer = Transfer::new(&[
        (record_type::PEER_DEVICE, hint.encode()),
        call("local-call", OTHER_PEER, true),
        call("From-File", PEER, true),
        call("incoming", PEER, false),
    ]);

    let (summary, outcome) = transfer.import(&store, &transfer.file);
    outcome.unwrap();
    assert_eq!((summary.calls_added, summary.calls_kept), (2, 1));
    assert_eq!(summary.chats, [CHAT], "one chat to refresh, named once");
    let calls = store.calls(10).unwrap();
    assert_eq!(calls.len(), 3);
    assert!(
        calls.contains(&held_call),
        "the outcome and peer logged here win"
    );
    let imported = calls.iter().find(|c| c.id == "From-File").unwrap();
    assert_eq!(imported.peer_name, "Local name");
    assert_eq!(
        (imported.started_at, imported.ended_at),
        (Some(7_000), Some(16_000))
    );
    assert!(store.all_peer_devices().unwrap().is_empty());

    assert_eq!(store.message_count().unwrap(), 2);
    let own = records::dashed(&USER).unwrap();
    let row = store.message("call-from-file").unwrap().unwrap();
    assert_eq!(
        row,
        Message {
            id: "call-from-file".into(),
            chat_id: CHAT.into(),
            from_user_id: own.clone(),
            to_user_id: peer.clone(),
            is_sent_by_me: true,
            timestamp: 7_000,
            order_key: payload::local_order_key(7_000, "call-from-file"),
            content_type: payload::CONTENT_TYPE_CALL,
            delivery_status: delivery::DELIVERED,
            ..Default::default()
        }
    );
    let row = store.message("call-incoming").unwrap().unwrap();
    assert_eq!((row.from_user_id, row.to_user_id), (peer, own));
    assert!(!row.is_sent_by_me);

    let (replay, outcome) = transfer.import(&store, &transfer.file);
    outcome.unwrap();
    assert_eq!((replay.calls_added, replay.calls_kept), (0, 3));
    assert!(replay.chats.is_empty(), "nothing new to show");
    assert_eq!(store.calls(10).unwrap(), calls);
    assert_eq!(store.message_count().unwrap(), 2);
}

/// Search finds an imported message by what its author wrote: the text, or a photo's caption.
#[test]
fn an_imported_message_is_found_by_its_words() {
    let transfer = Transfer::new(&[
        (record_type::MESSAGE, record("said", PEER)),
        (record_type::MESSAGE, photo("shown", MEDIA)),
    ]);
    let store = store();
    let (summary, outcome) = transfer.import(&store, &transfer.file);
    outcome.unwrap();
    assert_eq!(summary.chats, [CHAT]);
    let found = |words: &str| -> Vec<String> {
        let hits = store.search(words, 10).unwrap();
        hits.into_iter().map(|h| h.message_id).collect()
    };
    assert_eq!(found("from file"), ["said"]);
    assert_eq!(found("a caption"), ["shown"]);
}

pub(super) fn on_disk(dir: &tempfile::TempDir) -> Store {
    seeded(Store::open(dir.path().join("construct.db"), &[17; 32]).unwrap())
}

fn media_files(dir: &tempfile::TempDir) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(dir.path().join("media")) else {
        return Vec::new();
    };
    let mut names: Vec<_> = entries
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

pub(super) fn opened(dir: &tempfile::TempDir, id: &str) -> Vec<u8> {
    let path = dir.path().join("media").join(id);
    let mut reader = SealedReader::open(&path, &MEDIA_KEY, &media_context(id)).unwrap();
    let mut clear = Vec::new();
    while let Some(chunk) = reader.next_chunk().unwrap() {
        clear.extend(chunk);
    }
    clear
}

/// A blob a message names is sealed beside the store and opens byte for byte; one nobody names
/// leaves no file. A second transfer keeps the file it finds.
#[test]
fn media_are_sealed_beside_the_store_once() {
    let bytes: Vec<u8> = (0..150_000u32).map(|i| i as u8).collect();
    let stray = "00000000-0000-4000-8000-000000000079";
    let transfer = Transfer::carrying(Cargo {
        rows: &[(record_type::MESSAGE, photo("shown", MEDIA))],
        media: &[(MEDIA, &bytes), (stray, b"planted")],
    });
    let dir = tempfile::tempdir().unwrap();
    let store = on_disk(&dir);
    // Left by an import the system killed in the middle of a blob.
    std::fs::create_dir(dir.path().join("media")).unwrap();
    let part = format!(".{stray}.history-part");
    std::fs::write(dir.path().join("media").join(part), b"half").unwrap();

    let (summary, outcome) = transfer.import(&store, &transfer.file);
    outcome.unwrap();
    assert_eq!(
        (
            summary.media_added,
            summary.media_kept,
            summary.media_refused
        ),
        (1, 0, 1)
    );
    assert_eq!(summary.media_bytes_total, 150_007);
    assert_eq!(summary.media_bytes_received, 150_000);
    assert!(!summary.media_follows);
    assert_eq!(media_files(&dir), [MEDIA]);
    assert_eq!(opened(&dir, MEDIA), bytes);

    let before = std::fs::read(dir.path().join("media").join(MEDIA)).unwrap();
    let (replay, outcome) = transfer.import(&store, &transfer.file);
    outcome.unwrap();
    assert_eq!((replay.media_added, replay.media_kept), (0, 1));
    assert_eq!(replay.media_bytes_received, 150_000, "the bar still fills");
    assert_eq!(
        std::fs::read(dir.path().join("media").join(MEDIA)).unwrap(),
        before
    );
}

/// A transfer cut in the middle of a blob keeps its messages and leaves no part of the file, even
/// while the platform still holds the stopped import; the next one brings it.
#[test]
fn a_transfer_cut_in_a_blob_leaves_no_file() {
    let bytes = vec![5; 200_000];
    let transfer = Transfer::carrying(Cargo {
        rows: &[(record_type::MESSAGE, photo("shown", MEDIA))],
        media: &[(MEDIA, &bytes)],
    });
    let dir = tempfile::tempdir().unwrap();
    let store = on_disk(&dir);
    let cut = transfer.file.len() - 80_000;
    let held = || Pins::Devices(vec![fingerprint(&transfer.old)]);
    let (stopped, outcome) = transfer.run(&store, &transfer.file[..cut], held());
    assert!(matches!(
        outcome,
        Err(ImportError::History(HistoryFailure::Truncated))
    ));
    let summary = stopped.summary();
    assert_eq!((summary.messages_added, summary.media_added), (1, 0));
    assert!(summary.media_bytes_received > 0, "the blob had begun");
    assert_eq!(summary.pins, None, "only a whole one counts");
    assert!(media_files(&dir).is_empty());

    // The same with a chunk that does not open.
    let mut spoilt = transfer.file.clone();
    spoilt[cut] ^= 1;
    let (_stopped, outcome) = transfer.run(&store, &spoilt, held());
    assert!(matches!(
        outcome,
        Err(ImportError::History(HistoryFailure::ChunkOpenFailed))
    ));
    assert!(media_files(&dir).is_empty());

    let (summary, outcome) = transfer.import(&store, &transfer.file);
    outcome.unwrap();
    assert_eq!((summary.messages_kept, summary.media_added), (1, 1));
    assert_eq!(opened(&dir, MEDIA), bytes);
}

/// A file that cannot be written stops the import and says so; the messages are there.
#[test]
fn a_media_file_that_cannot_be_written_is_an_error() {
    let transfer = Transfer::carrying(Cargo {
        rows: &[(record_type::MESSAGE, photo("shown", MEDIA))],
        media: &[(MEDIA, b"bytes")],
    });
    let (summary, outcome) = transfer.import(&store(), &transfer.file);
    assert!(matches!(outcome, Err(ImportError::Media(SealError::Io(_)))));
    assert_eq!((summary.messages_added, summary.media_added), (1, 0));
    assert!(matches!(
        MediaPlace::new(&[1; 16], None),
        Err(SealError::InvalidKey(16))
    ));
}

/// One transfer over the local network, from `old` to `new`.
fn nearby(store: &Store, phase: u8, cargo: Cargo<'_>) -> ImportSummary {
    let (old, new) = (TestDevice::new(1), TestDevice::new(7));
    let mut sender = Sender::nearby(&old, USER, &new.peer(), false, None).unwrap();
    let held = Pins::Devices(vec![fingerprint(&old)]);
    let mut import = Import::new(Source::Nearby, USER, held, place(), 12_345);
    let mut input = sender.first_frame().to_vec();
    let mut at = 0;
    loop {
        let need = import.need().unwrap();
        if need == 0 {
            break;
        }
        let status = import.feed(store, &input[at..at + need]).unwrap();
        at += need;
        if let Status::AwaitKeys { .. } = status {
            let listed = Listed::new(&old, None);
            let reply = import.accept_sender(&new, &[listed.view()]).unwrap();
            sender.accept_reply(&reply.expect("a reply")).unwrap();
            input.extend(cargo.write(&mut sender, phase));
        }
    }
    assert_eq!(at, input.len());
    import.end_of_input().unwrap();
    assert_eq!(
        import.summary().pins.as_deref(),
        Some(&fingerprint(&old)[..])
    );
    import.summary().clone()
}

/// Nearby, the transcript comes first and its media in a transfer of their own, where no message
/// names them: the ones held here do. The photo is not among the first messages read.
#[test]
fn media_of_a_second_transfer_belong_to_the_messages_held() {
    let dir = tempfile::tempdir().unwrap();
    let store = on_disk(&dir);
    let filler: Vec<_> = (0..500)
        .map(|i| (record_type::MESSAGE, record(&format!("m{i:03}"), PEER)))
        .chain([(record_type::MESSAGE, photo("shown", MEDIA))])
        .collect();
    let first = nearby(
        &store,
        1,
        Cargo {
            rows: &filler,
            media: &[],
        },
    );
    assert_eq!(first.messages_added, 501);
    assert!(first.media_follows);

    let stray = "00000000-0000-4000-8000-000000000079";
    let second = nearby(
        &store,
        2,
        Cargo {
            rows: &[],
            media: &[(MEDIA, b"the photo"), (stray, b"planted")],
        },
    );
    assert_eq!((second.media_added, second.media_refused), (1, 1));
    assert!(!second.media_follows);
    assert_eq!(opened(&dir, MEDIA), b"the photo");
    assert_eq!(media_files(&dir), [MEDIA]);
}

/// A verified skip ends the import whole: nothing written, nothing to answer, and the device it
/// came from is known.
#[test]
fn a_skip_names_the_device_it_came_from() {
    let (old, new) = (TestDevice::new(1), TestDevice::new(7));
    let sender = Sender::nearby(&old, USER, &new.peer(), true, None).unwrap();
    let store = store();
    let mut import = Import::new(Source::Nearby, USER, Pins::DirectoryOnly, place(), 1);
    let frame = sender.first_frame();
    let mut at = 0;
    while at < frame.len() {
        let need = import.need().unwrap();
        import.feed(&store, &frame[at..at + need]).unwrap();
        at += need;
    }
    let listed = Listed::new(&old, None);
    assert_eq!(import.accept_sender(&new, &[listed.view()]).unwrap(), None);
    assert_eq!(import.feed(&store, &[]).unwrap(), Status::Skipped);
    import.end_of_input().unwrap();
    assert_eq!(
        *import.summary(),
        ImportSummary {
            pins: Some(fingerprint(&old).to_vec()),
            ..Default::default()
        }
    );
}

/// Whom the import believes. The sender is the pinned device, or a certificate leads to it from
/// the pinned one or from this one, or (after a link where this device showed the QR) the
/// directory is taken at its word. Anything else is refused before a record is read.
#[test]
fn a_sender_is_believed_by_pin_or_certificate_only() {
    let transfer = Transfer::new(&[(record_type::MESSAGE, record("one", PEER))]);
    let (old, new) = (&transfer.old, &transfer.new);
    let (first, stranger) = (TestDevice::new(3), TestDevice::new(4));
    let own = || Listed::new(new, None);
    let judge = |held: Pins, account: &[Listed]| -> Result<(), ImportError> {
        let mut import = transfer.start(held);
        let header = import.need().unwrap();
        import.feed(&store(), &transfer.file[..header]).unwrap();
        let account: Vec<_> = account.iter().map(Listed::view).collect();
        import.accept_sender(new, &account).map(drop)
    };
    let refused = |outcome: Result<(), ImportError>, why: HistoryFailure| {
        assert!(
            matches!(outcome, Err(ImportError::History(f)) if f == why),
            "{outcome:?}, not {why}"
        );
    };
    let pinned = |d: &TestDevice| Pins::Devices(vec![fingerprint(d)]);

    judge(pinned(old), &[own(), Listed::new(old, None)]).unwrap();
    judge(Pins::DirectoryOnly, &[own(), Listed::new(old, None)]).unwrap();
    // Linked by another device, then shown the sender's code.
    let shown = Pins::Devices(vec![fingerprint(&first), fingerprint(old)]);
    judge(shown, &[own(), Listed::new(old, None)]).unwrap();
    // This device linked the sender itself, so it holds no pin of it.
    judge(Pins::Devices(vec![]), &[own(), Listed::new(old, Some(new))]).unwrap();
    // The device that linked this one vouched for the sender, or for the one that did.
    let first_listed = || Listed::new(&first, None);
    judge(
        pinned(&first),
        &[own(), first_listed(), Listed::new(old, Some(&first))],
    )
    .unwrap();
    judge(
        pinned(&first),
        &[
            Listed::new(old, Some(&stranger)),
            Listed::new(&stranger, Some(&first)),
            first_listed(),
        ],
    )
    .unwrap();

    refused(
        judge(Pins::Devices(vec![]), &[own(), Listed::new(old, None)]),
        HistoryFailure::QrPinAbsent,
    );
    refused(
        judge(
            pinned(&first),
            &[own(), first_listed(), Listed::new(old, None)],
        ),
        HistoryFailure::QrPinMismatch,
    );
    refused(
        judge(
            Pins::Devices(vec![]),
            &[
                own(),
                Listed::new(&stranger, None),
                Listed::new(old, Some(&stranger)),
            ],
        ),
        HistoryFailure::QrPinAbsent,
    );
    // Neither this device nor the pinned one is listed: a certificate then proves nothing.
    refused(
        judge(
            Pins::Devices(vec![]),
            &[
                Listed::new(&stranger, None),
                Listed::new(old, Some(&stranger)),
            ],
        ),
        HistoryFailure::QrPinAbsent,
    );
    assert!(matches!(
        judge(pinned(old), &[own()]),
        Err(ImportError::UnknownSender)
    ));
}

/// The device linked through a second one refuses the first; its code settles it, and every device
/// the first one linked with it. Mutations: any listed device is known; the id alone is enough; the
/// pins held before are lost.
#[test]
fn a_check_code_names_a_device_the_directory_lists() {
    let transfer = Transfer::new(&[]);
    let (first, new) = (&transfer.old, &transfer.new);
    let second = TestDevice::new(3);
    let account = [
        Listed::new(first, None),
        Listed::new(&second, Some(first)),
        Listed::new(new, Some(&second)),
    ];
    let listed: Vec<_> = account.iter().map(Listed::view).collect();
    let held = || Pins::Devices(vec![fingerprint(&second)]);
    let code = |d: &Listed, fingerprint| CheckCode {
        device_id: d.view().device_id.to_owned(),
        fingerprint,
    };
    let check = |code, account: &[OfferedDevice<'_>]| trust::check(new, &code, account, held());

    assert_eq!(
        check(code(&account[0], fingerprint(first)), &listed),
        Ok(Checked::Known {
            pins: vec![fingerprint(&second), fingerprint(first)]
        })
    );
    assert_eq!(
        check(code(&account[0], fingerprint(&second)), &listed),
        Ok(Checked::OtherKeys)
    );
    assert_eq!(
        check(code(&account[0], fingerprint(first)), &listed[1..]),
        Ok(Checked::NotListed)
    );
    assert_eq!(
        check(code(&account[2], fingerprint(new)), &listed),
        Ok(Checked::ThisDevice)
    );
}
