//! Anna kept the chat, Borya lost the phone and the phrase and has a new account: both ends of
//! handing the chat over.

use super::import::*;
use super::*;
use crate::crypto::kyber_prekey_auth::kyber_prekey_sign_message_v2;
use crate::history::discovery::qr_fingerprint;
use crate::history::export::{Export, ExportError, ExportSummary, Next, Prekey, Target};
use crate::history::import::{Import, ImportError, ImportSummary, SharedChatOffer};
use crate::history::project::{self, MessageExport};
use crate::history::records::{self, MessageBody, MessageRecord, ReactionRecord};
use crate::history::shared_chat::{self, RemovedCopy, SharedChat, SharedChatSize};
use crate::protobuf_wire::FieldWriter;
use construct_store::sealed_file::{media_context, seal};
use construct_store::{
    CallRecord, Chat, Contact, MediaEntry, MediaKind, Message, Note, Reaction, Store, delivery,
    payload,
};
use std::collections::HashMap;

const ANNA: [u8; 16] = [4; 16];
const PAST: [u8; 16] = [5; 16];
const SECRET: [u8; 32] = [0x5e; 32];
const SIGNED_AT: u64 = 1_800_000_000;
const SHARED: &str = "anna-and-borya";
const PHOTO: &str = "00000000-0000-4000-8000-000000000011";

fn id(account: [u8; 16]) -> String {
    records::dashed(&account).unwrap()
}

struct Handed {
    sent: ExportSummary,
    offer: SharedChatOffer,
    got: ImportSummary,
}

struct Handover {
    anna: TestDevice,
    borya: TestDevice,
    prekey_signature: Vec<u8>,
}

impl Handover {
    fn new() -> Self {
        let (anna, borya) = (TestDevice::new(1), TestDevice::new(7));
        let message = kyber_prekey_sign_message_v2(SIGNED_AT, &borya.kyber_public);
        let prekey_signature = borya.sign_hybrid(&message).unwrap();
        Self {
            anna,
            borya,
            prekey_signature,
        }
    }

    fn share(&self, from: &Store, with_media: bool) -> Result<Export, ExportError> {
        let code = qr_fingerprint(
            &self.borya.identity_public().unwrap(),
            &self.borya.hybrid_public,
        );
        self.share_to(from, with_media, &Listed::new(&self.borya, None), code)
    }

    /// `listed` is what the directory says of Borya's device, `code` the keys it showed.
    fn share_to(
        &self,
        from: &Store,
        with_media: bool,
        listed: &Listed,
        code: [u8; 32],
    ) -> Result<Export, ExportError> {
        let device = hex::encode(device_id_raw(&self.borya.identity_public().unwrap()));
        let target = Target {
            device_id: &device,
            account: &[listed.view()],
            held: Pins::Devices(vec![code]),
            prekey: Prekey {
                id: self.borya.kyber_id,
                public: &self.borya.kyber_public,
                created_at: SIGNED_AT,
                hybrid_signature: &self.prekey_signature,
            },
        };
        Export::shared_chat(
            &self.anna,
            SharedChat::of(from, ANNA, SHARED)?,
            with_media.then_some(from),
            &target,
            &SECRET,
            place(),
            HashMap::new(),
        )
    }

    fn take(&self) -> Import {
        Import::shared_chat(USER, &id(ANNA), &SECRET, place(), 12_345)
    }

    /// The whole of it over one connection, with Borya's yes.
    fn hand_over(&self, from: &Store, into: &Store, with_media: bool) -> Handed {
        let mut export = self.share(from, with_media).unwrap();
        let mut import = self.take();
        self.connect(&mut export, &mut import, from, into, true)
            .unwrap();
        import.end_of_input().unwrap();
        Handed {
            sent: export.summary().clone(),
            offer: import.offer().unwrap().clone(),
            got: import.summary().clone(),
        }
    }

    fn connect(
        &self,
        export: &mut Export,
        import: &mut Import,
        from: &Store,
        into: &Store,
        agrees: bool,
    ) -> Result<(), ImportError> {
        let mut back = Vec::new();
        loop {
            let written = match export.next(from).unwrap() {
                Next::Write(bytes) => bytes,
                Next::AwaitReply => {
                    export.accept_reply(&std::mem::take(&mut back)).unwrap();
                    continue;
                }
                Next::AwaitConsent if agrees => {
                    export.accept_consent(&std::mem::take(&mut back)).unwrap();
                    continue;
                }
                Next::AwaitConsent | Next::Done => return Ok(()),
                Next::NeedMedia { media_id } => panic!("nobody has {media_id}"),
            };
            back.extend(self.read(import, into, &written, agrees)?);
        }
    }

    fn read(
        &self,
        import: &mut Import,
        into: &Store,
        mut input: &[u8],
        agrees: bool,
    ) -> Result<Vec<u8>, ImportError> {
        let mut back = Vec::new();
        while !input.is_empty() {
            let need = import.need()?;
            assert!(need > 0 && need <= input.len(), "a step is read whole");
            let status = import.feed(into, &input[..need])?;
            input = &input[need..];
            match status {
                Status::AwaitKeys { .. } => {
                    let listed = Listed::new(&self.anna, None);
                    back.extend(
                        import
                            .accept_sender(&self.borya, &[listed.view()])?
                            .unwrap(),
                    );
                }
                Status::AwaitConsent => {
                    assert_eq!(import.need()?, 0);
                    assert!(input.is_empty(), "the first record goes alone");
                    if agrees {
                        back.extend(import.consent()?);
                    }
                }
                _ => {}
            }
        }
        Ok(back)
    }
}

fn message(id_: &str, chat: &str, from: [u8; 16], to: [u8; 16], at: i64) -> Message {
    Message {
        id: id_.into(),
        chat_id: chat.into(),
        from_user_id: id(from),
        to_user_id: id(to),
        is_sent_by_me: from == ANNA,
        body: payload::encode(payload::kind::TEXT, id_.as_bytes()),
        timestamp: at,
        order_key: payload::local_order_key(at, id_),
        delivery_status: delivery::DELIVERED,
        ..Default::default()
    }
}

fn photo_body() -> Vec<u8> {
    let mut media = FieldWriter::default();
    media.bytes(6, b"image/jpeg");
    media.bytes(13, PHOTO.as_bytes());
    let mut content = FieldWriter::default();
    content.always_bytes(2, &media.out);
    payload::encode(payload::kind::MESSAGE_CONTENT, &content.out)
}

fn reaction(target: &str, by: [u8; 16]) -> Reaction {
    Reaction {
        target_message_id: target.into(),
        reactor_user_id: id(by),
        emoji: "👍".into(),
        timestamp_ms: 50,
        received_at: Some(51),
    }
}

/// What Anna's phone holds: the chat with Borya's past account, gone on with his new one; a chat
/// with somebody else.
fn annas(store: Store) -> Store {
    for (chat, peer) in [(SHARED, PAST), ("with-another", OTHER_PEER)] {
        store
            .insert_contact(&Contact {
                id: id(peer),
                display_name: "somebody".into(),
                is_blocked: true,
                ..Default::default()
            })
            .unwrap();
        store
            .insert_chat(&Chat {
                id: chat.into(),
                peer_id: id(peer),
                ..Default::default()
            })
            .unwrap();
    }
    store
        .insert_contact(&Contact {
            id: id(USER),
            ..Default::default()
        })
        .unwrap();
    let base = |name: &str, from, to, at| message(name, SHARED, from, to, at);
    for m in [
        base("his", PAST, ANNA, 1_000),
        Message {
            transcript_text: Some("what Anna's phone heard".into()),
            transcript_language: Some("ru".into()),
            transcript_generated_at: Some(9_000),
            ..base("hers", ANNA, PAST, 2_000)
        },
        Message {
            body: photo_body(),
            ..base("photo", PAST, ANNA, 3_000)
        },
        Message {
            delivery_status: delivery::FAILED,
            ..base("never-left", ANNA, PAST, 4_000)
        },
        Message {
            body: payload::encode(payload::kind::PROFILE, &[1, 2, 3]),
            ..base("a-profile", PAST, ANNA, 5_000)
        },
        Message {
            content_type: payload::CONTENT_TYPE_CALL,
            ..base("call-1", PAST, ANNA, 6_000)
        },
        // Borya's phone would refuse it, and the whole chat with it.
        base("a-stray", OTHER_PEER, ANNA, 2_600),
        message("to-another", "with-another", ANNA, OTHER_PEER, 2_500),
    ] {
        store.insert_message(&m, None).unwrap();
    }
    store
        .upsert_call(&CallRecord {
            id: "1".into(),
            peer_user_id: id(PAST),
            ..Default::default()
        })
        .unwrap();
    for r in [
        reaction("his", ANNA),
        reaction("hers", PAST),
        reaction("photo", OTHER_PEER),
        reaction("to-another", OTHER_PEER),
    ] {
        store.upsert_reaction(&r).unwrap();
    }
    store.continue_chat(SHARED, &id(USER), 7_000).unwrap();
    store
        .insert_message(&message("since", SHARED, USER, ANNA, 8_000), None)
        .unwrap();
    // Somebody else's copy, which Anna got the same way.
    store
        .insert_message(
            &Message {
                past_account: Some(id(PAST)),
                copied_from: Some(id(PAST)),
                ..base("a-copy", PAST, ANNA, 2_200)
            },
            None,
        )
        .unwrap();
    store
}

/// Borya's new phone: Anna is a contact, and they have talked since.
fn boryas(store: Store) -> Store {
    store
        .insert_contact(&Contact {
            id: id(ANNA),
            display_name: "Anna".into(),
            ..Default::default()
        })
        .unwrap();
    store
        .insert_chat(&Chat {
            id: "with-anna".into(),
            peer_id: id(ANNA),
            unread_count: 3,
            ..Default::default()
        })
        .unwrap();
    let since = Message {
        is_sent_by_me: true,
        ..message("since", "with-anna", USER, ANNA, 8_000)
    };
    store.insert_message(&since, None).unwrap();
    store
}

fn in_memory() -> Store {
    Store::open_in_memory(&[17; 32]).unwrap()
}

fn transcript(store: &Store, chat: &str) -> Vec<String> {
    let page = store.messages_before(chat, None, 100).unwrap();
    page.into_iter().map(|m| m.id).collect()
}

fn offered() -> SharedChatOffer {
    SharedChatOffer {
        from_account: id(ANNA),
        past_accounts: vec![id(PAST)],
        messages: 3,
        media_bytes: 0,
        first_message_ms: 1_000,
        last_message_ms: 3_000,
    }
}

/// The three messages Anna and Borya's past account exchanged come over, each on its side and in
/// its place, marked; nothing else on Anna's phone does. Mutations: hand over what was said since,
/// a copy, an unsent message, a profile or a transcript; take the side from the record.
#[test]
fn a_chat_comes_over_with_nothing_beside_it() {
    let (from, into) = (annas(in_memory()), boryas(in_memory()));
    let Handed { sent, offer, got } = Handover::new().hand_over(&from, &into, false);

    assert_eq!(offer, offered());
    assert_eq!(
        transcript(&into, "with-anna"),
        ["his", "hers", "photo", "since"]
    );
    for (name, ours) in [("his", true), ("hers", false), ("photo", true)] {
        let m = into.message(name).unwrap().unwrap();
        let held = from.message(name).unwrap().unwrap();
        assert_eq!(m.is_sent_by_me, ours, "{name}");
        assert_eq!(m.copied_from.as_deref(), Some(id(ANNA).as_str()), "{name}");
        assert_eq!(m.past_account, None, "{name}: Anna is who the chat is with");
        assert_eq!(m.from_user_id, held.from_user_id, "{name}");
        assert_eq!(m.delivery_status, delivery::DELIVERED, "{name}");
        assert_eq!(m.transcript_text, None, "{name}");
        assert_eq!(m.transcript_language, None, "{name}");
        assert_eq!(m.transcript_generated_at, None, "{name}");
    }
    let since = into.message("since").unwrap().unwrap();
    assert_eq!(since.copied_from, None);
    // Borya's own reaction is his, under the account he has now; a stranger's does not travel.
    let by = |target: &str| -> Vec<String> {
        let all = into.reactions(target).unwrap();
        all.into_iter().map(|r| r.reactor_user_id).collect()
    };
    assert_eq!(by("his"), [id(ANNA)]);
    assert_eq!(by("hers"), [id(USER)]);
    assert!(by("photo").is_empty());

    assert_eq!(into.chats().unwrap().len(), 1);
    assert_eq!(into.every_contact(None).unwrap().len(), 1);
    assert!(into.calls(10).unwrap().is_empty());
    let chat = into.chat("with-anna").unwrap().unwrap();
    assert_eq!(chat.unread_count, 3, "nothing new to read");

    assert_eq!((sent.messages, sent.reactions, sent.calls), (3, 2, 0));
    assert_eq!((sent.messages_unsent, sent.rows_invalid), (1, 2));
    assert_eq!((got.messages_added, got.reactions_added), (3, 2));
    assert!(!got.media_follows, "one transfer is all of it");
    assert_eq!(got.pins, None, "Anna's device is no device of Borya's");
}

/// Until Borya says yes nothing is written on his phone and no message leaves Anna's. Mutations:
/// apply before the answer; send on without it.
#[test]
fn nothing_moves_before_the_answer() {
    let (from, into) = (annas(in_memory()), boryas(in_memory()));
    let pair = Handover::new();
    let (mut export, mut import) = (pair.share(&from, false).unwrap(), pair.take());
    pair.connect(&mut export, &mut import, &from, &into, false)
        .unwrap();

    assert_eq!(import.offer(), Some(&offered()));
    assert_eq!(export.summary().messages, 0);
    assert_eq!(transcript(&into, "with-anna"), ["since"]);
    for _ in 0..2 {
        assert_eq!(export.next(&from).unwrap(), Next::AwaitConsent);
    }
    // He closes it: a stream cut short here, as on hers.
    assert!(matches!(
        import.end_of_input(),
        Err(ImportError::History(HistoryFailure::Truncated))
    ));
    // An answer somebody on the same network made up.
    assert!(export.accept_consent(&[7; 32]).is_err());
    assert!(matches!(export.next(&from), Err(ExportError::Stopped)));
}

/// Whoever did not see the code gives nothing to Borya and gets nothing from Anna, though the
/// directory lists both devices. Mutations: leave the secret out of the key on either side.
#[test]
fn without_the_secret_of_the_code_nothing_is_read() {
    let (from, into) = (annas(in_memory()), boryas(in_memory()));
    let pair = Handover::new();
    let mut export = pair.share(&from, false).unwrap();
    let mut import = Import::shared_chat(USER, &id(ANNA), &[1; 32], place(), 12_345);
    assert!(matches!(
        pair.connect(&mut export, &mut import, &from, &into, true),
        Err(ImportError::History(HistoryFailure::ChunkOpenFailed))
    ));
    assert_eq!(import.offer(), None);
    assert_eq!(transcript(&into, "with-anna"), ["since"]);
}

/// Anna's phone gives the chat to the keys the code named and to no other the directory comes up
/// with, and not to a device the new account does not have.
#[test]
fn only_the_device_that_showed_the_code_is_given_the_chat() {
    let from = annas(in_memory());
    let pair = Handover::new();
    let listed = Listed::new(&pair.borya, None);
    let of_other = fingerprint(&TestDevice::new(7));
    assert!(matches!(
        pair.share_to(&from, false, &listed, of_other),
        Err(ExportError::History(HistoryFailure::QrPinMismatch))
    ));
    let stranger = Listed::new(&TestDevice::new(7), None);
    assert!(matches!(
        pair.share_to(&from, false, &stranger, fingerprint(&pair.borya)),
        Err(ExportError::UnknownReceiver)
    ));
}

/// Borya's phone takes it from a device of Anna's and from no other.
#[test]
fn only_a_device_of_the_contact_hands_the_chat_over() {
    let (from, into) = (annas(in_memory()), boryas(in_memory()));
    let pair = Handover::new();
    let (mut export, mut import) = (pair.share(&from, false).unwrap(), pair.take());
    let Next::Write(opening) = export.next(&from).unwrap() else {
        panic!("the opening goes first")
    };
    let need = import.need().unwrap();
    import.feed(&into, &opening[..need]).unwrap();
    import.feed(&into, &opening[need..]).unwrap();
    let stranger = Listed::new(&TestDevice::new(1), None);
    assert!(matches!(
        import.accept_sender(&pair.borya, &[stranger.view()]),
        Err(ImportError::UnknownSender)
    ));
}

/// Our own account's history and a contact's chat never stand in for each other, whichever comes.
#[test]
fn a_shared_chat_and_our_own_history_are_told_apart() {
    let pair = Handover::new();
    let refused = |mut import: Import, frame: &[u8]| {
        let into = in_memory();
        let need = import.need().unwrap();
        import.feed(&into, &frame[..need]).unwrap();
        matches!(
            import.feed(&into, &frame[need..]),
            Err(ImportError::History(HistoryFailure::Malformed))
        )
    };
    let shared = Sender::shared_chat(&pair.anna, USER, &pair.borya.peer(), &SECRET).unwrap();
    let own = |skip| Sender::nearby(&pair.anna, USER, &pair.borya.peer(), skip, None).unwrap();
    let import = || Import::new(Source::Nearby, USER, Pins::DirectoryOnly, place(), 0);
    assert!(refused(import(), shared.first_frame()));
    assert!(refused(pair.take(), own(false).first_frame()));
    assert!(refused(pair.take(), own(true).first_frame()));
}

/// Once more changes nothing, and adds what the first time did not bring: here the file. Then the
/// whole copy goes at once, with its reactions and its file, and what they said themselves stays.
/// Mutations: count or keep what is there twice; name a file another message still has.
#[test]
fn a_second_time_adds_what_is_missing_and_the_copy_leaves_whole() {
    let (anna, borya) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let open =
        |dir: &tempfile::TempDir| Store::open(dir.path().join("construct.db"), &[17; 32]).unwrap();
    let (from, into) = (annas(open(&anna)), boryas(open(&borya)));
    let clear = vec![3u8; 90_000];
    std::fs::create_dir_all(anna.path().join("media")).unwrap();
    std::fs::write(
        anna.path().join("media").join(PHOTO),
        seal(&clear, &MEDIA_KEY, &media_context(PHOTO)).unwrap(),
    )
    .unwrap();
    let size = shared_chat::size(&from, ANNA, SHARED, &place(), &HashMap::new()).unwrap();
    assert_eq!(
        size,
        SharedChatSize {
            messages: 3,
            first_message_ms: 1_000,
            last_message_ms: 3_000,
            media: 1,
            media_bytes: 90_000,
        }
    );

    let pair = Handover::new();
    pair.hand_over(&from, &into, false);
    assert!(!borya.path().join("media").join(PHOTO).exists());
    let Handed { offer, got, .. } = pair.hand_over(&from, &into, true);
    assert_eq!(offer.media_bytes, 90_000);
    assert_eq!((got.messages_added, got.messages_kept), (0, 3));
    assert_eq!((got.reactions_added, got.reactions_kept), (0, 2));
    assert_eq!(got.media_added, 1);
    assert_eq!(opened(&borya, PHOTO), clear);
    assert_eq!(transcript(&into, "with-anna").len(), 4);

    let copies = into.chat_copies("with-anna").unwrap();
    assert_eq!((copies.len(), copies[0].messages), (1, 3));
    let forwarded = Message {
        body: photo_body(),
        ..message("forwarded", "with-anna", USER, ANNA, 9_000)
    };
    let remove = || shared_chat::remove_copy(&into, "with-anna", &id(ANNA)).unwrap();
    into.insert_message(&forwarded, None).unwrap();
    assert_eq!(
        remove(),
        RemovedCopy {
            messages: 3,
            media: vec![],
        },
        "the file is still in the forwarded message"
    );
    into.delete_message("forwarded").unwrap();
    pair.hand_over(&from, &into, true);
    let kept = MediaEntry {
        item: 0,
        media_id: PHOTO.into(),
        kind: MediaKind::Photo,
        byte_size: 1,
    };
    let note = Note {
        id: "kept".into(),
        ..Default::default()
    };
    into.insert_note(&note, None, &[kept]).unwrap();
    assert_eq!(remove().media, Vec::<String>::new(), "a note keeps it");
    into.delete_notes(&["kept".into()]).unwrap();
    pair.hand_over(&from, &into, true);
    assert_eq!(
        remove(),
        RemovedCopy {
            messages: 3,
            media: vec![PHOTO.into()],
        }
    );
    assert_eq!(transcript(&into, "with-anna"), ["since"]);
    assert!(into.all_reactions().unwrap().is_empty());
}

/// On to Borya's second device with the rest of his history: still a copy, still his on his side,
/// and one that says who gave it as somebody else is refused. Mutation: drop the field either way.
#[test]
fn the_mark_goes_along_to_our_own_second_device() {
    use crate::history::project::{MessageExport, MessageImport, export_message, import_message};
    let (from, into) = (annas(in_memory()), boryas(in_memory()));
    Handover::new().hand_over(&from, &into, false);
    for name in ["his", "hers"] {
        let held = into.message(name).unwrap().unwrap();
        let MessageExport::Record { record, .. } =
            export_message(&held, &id(USER), Some(&id(ANNA)))
        else {
            panic!("a record")
        };
        let MessageImport::Row { peer_id, message } = import_message(&record, &id(USER)).unwrap()
        else {
            panic!("a row")
        };
        assert_eq!(peer_id, id(ANNA));
        let as_held = Message {
            chat_id: held.chat_id.clone(),
            ..*message
        };
        assert_eq!(as_held, held);

        let mut of_other = MessageRecord::decode(&record).unwrap();
        of_other.copied_from = OTHER_PEER.to_vec();
        let refused = import_message(&of_other.encode(), &id(USER));
        assert_eq!(refused, Err(HistoryFailure::Malformed));
    }
}

/// A sender that says one thing and sends another. `rows` follow a manifest of `messages` messages
/// between `first` and `last`, from Anna and the past account unless `change`d.
struct Lie {
    from_account: [u8; 16],
    past_accounts: Vec<Vec<u8>>,
    phase: u64,
    messages: u64,
    time: (i64, i64),
}

impl Default for Lie {
    fn default() -> Self {
        Self {
            from_account: ANNA,
            past_accounts: vec![PAST.to_vec()],
            phase: 1,
            messages: 2,
            time: (10, 20),
        }
    }
}

impl Lie {
    fn manifest(&self, snapshot_id: [u8; 16]) -> Vec<u8> {
        let chat = wire::SharedChat {
            from_account: self.from_account.to_vec(),
            past_accounts: self.past_accounts.clone(),
            first_message_ms: self.time.0,
            last_message_ms: self.time.1,
        };
        let mut m = FieldWriter::default();
        m.varint(1, 1);
        m.bytes(2, &snapshot_id);
        m.bytes(3, &USER);
        m.varint(9, self.messages);
        m.varint(13, self.phase);
        m.always_bytes(14, &chat.encode());
        m.out
    }

    /// Up to the answer, then `rows`; what Borya's phone made of it, and his store.
    fn tell(&self, rows: &[(u8, Vec<u8>)]) -> (Result<(), ImportError>, Store) {
        let into = boryas(in_memory());
        let pair = Handover::new();
        let mut sender =
            Sender::shared_chat(&pair.anna, USER, &pair.borya.peer(), &SECRET).unwrap();
        let mut import = pair.take();
        let outcome = (|| {
            let reply = pair.read(&mut import, &into, sender.first_frame(), true)?;
            sender.accept_reply(&reply).unwrap();
            let manifest = sender
                .introduce(&self.manifest(sender.snapshot_id()))
                .unwrap();
            let yes = pair.read(&mut import, &into, &manifest, true)?;
            sender.accept_consent(&yes).unwrap();
            let mut out = Vec::new();
            for (kind, row) in rows {
                sender.push_record(*kind, row, &mut out).unwrap();
            }
            sender.finish(&mut out).unwrap();
            pair.read(&mut import, &into, &out, true)?;
            import.end_of_input()
        })();
        (outcome, into)
    }
}

fn said(name: &str, from: [u8; 16], to: [u8; 16], at: i64) -> MessageRecord {
    MessageRecord {
        id: name.into(),
        from_user_id: from.to_vec(),
        to_user_id: to.to_vec(),
        timestamp_unix_ms: at,
        body: Some(MessageBody::Content(records::text_content("words"))),
        ..Default::default()
    }
}

fn reacted(target: &str, by: [u8; 16]) -> (u8, Vec<u8>) {
    let record = ReactionRecord {
        target_message_id: target.into(),
        reactor_user_id: by.to_vec(),
        emoji: "👍".into(),
        timestamp_ms: 5,
    };
    (record_type::REACTION, record.encode())
}

/// The answer was given to what the first record said. Mutations: drop any one of the checks.
#[test]
fn what_was_not_agreed_to_is_refused() {
    let row = |r: MessageRecord| (record_type::MESSAGE, r.encode());
    let good = || row(said("one", PAST, ANNA, 10));
    let heard = MessageRecord {
        is_sent_by_me: true,
        transcript_text: "not what was said".into(),
        transcript_language: "ru".into(),
        transcript_generated_at_unix: 7,
        ..said("one", PAST, ANNA, 10)
    };
    let (done, into) = Lie::default().tell(&[
        row(heard),
        row(said("two", ANNA, PAST, 20)),
        reacted("one", ANNA),
        // On a message of theirs that is not of the copy: it goes nowhere.
        reacted("since", ANNA),
    ]);
    done.unwrap();
    assert_eq!(into.all_reactions().unwrap().len(), 1);
    let one = into.message("one").unwrap().unwrap();
    let heard = (
        one.transcript_text,
        one.transcript_language,
        one.transcript_generated_at,
    );
    assert_eq!(
        heard,
        (None, None, None),
        "only our own phone writes a transcript"
    );

    let malformed = |lie: Lie, rows: &[(u8, Vec<u8>)], what: &str| {
        let (outcome, into) = lie.tell(rows);
        assert!(
            matches!(
                outcome,
                Err(ImportError::History(HistoryFailure::Malformed))
            ),
            "{what}: {outcome:?}"
        );
        // The rows are in one block: none of them is kept.
        assert_eq!(transcript(&into, "with-anna"), ["since"], "{what}");
    };
    let bad = |r: MessageRecord, what: &str| malformed(Lie::default(), &[good(), row(r)], what);
    bad(said("x", OTHER_PEER, ANNA, 12), "from a stranger");
    bad(said("x", ANNA, OTHER_PEER, 12), "to a stranger");
    bad(said("x", USER, ANNA, 12), "from the account we have now");
    bad(said("x", PAST, PAST, 12), "not with Anna at all");
    bad(said("x", ANNA, ANNA, 12), "with herself");
    bad(said("x", PAST, ANNA, 9), "older than said");
    bad(said("x", PAST, ANNA, 21), "newer than said");
    bad(said("", PAST, ANNA, 12), "without an id");
    let copy = MessageRecord {
        copied_from: ANNA.to_vec(),
        ..said("x", PAST, ANNA, 12)
    };
    bad(copy, "a copy of a copy");
    let profile = MessageRecord {
        body: Some(MessageBody::Profile(vec![1])),
        ..said("x", PAST, ANNA, 12)
    };
    bad(profile, "a profile");
    let more = [
        good(),
        row(said("two", PAST, ANNA, 11)),
        row(said("three", PAST, ANNA, 12)),
    ];
    malformed(Lie::default(), &more, "more than said");
    malformed(
        Lie::default(),
        &[good(), reacted("one", OTHER_PEER)],
        "a stranger's reaction",
    );

    let default = Lie::default;
    let no_past = Lie {
        past_accounts: vec![],
        ..default()
    };
    malformed(no_past, &[], "with nobody");
    for (past, what) in [
        (ANNA.to_vec(), "Anna is no account of ours"),
        (USER.to_vec(), "the account we have now is not past"),
        (vec![5; 15], "no account id"),
    ] {
        let lie = Lie {
            past_accounts: vec![PAST.to_vec(), past],
            ..default()
        };
        malformed(lie, &[], what);
    }
    let lies = [
        (
            Lie {
                messages: 0,
                ..default()
            },
            "no messages",
        ),
        (
            Lie {
                phase: 2,
                ..default()
            },
            "media alone",
        ),
        (
            Lie {
                time: (20, 10),
                ..default()
            },
            "times the wrong way",
        ),
    ];
    for (lie, what) in lies {
        malformed(lie, &[], what);
    }

    let of_other = Lie {
        from_account: OTHER_PEER,
        ..default()
    };
    assert!(matches!(
        of_other.tell(&[]).0,
        Err(ImportError::History(
            HistoryFailure::EnvelopeManifestMismatch
        ))
    ));
}

/// Two phones' clocks differ, so a chat in its order is not in the order of its times: the first
/// record names the earliest and the latest, or the receiver refuses what lies outside them. And a
/// record says nothing of what only Anna's phone knows. Mutations: take the times of the first and
/// the last message; send the side or the transcript along.
#[test]
fn the_first_record_covers_every_message() {
    let store = annas(in_memory());
    for (name, order, at) in [
        ("early", 3_500, 500),
        ("late", 3_600, 6_500),
        ("then", 3_700, 3_100),
    ] {
        let m = Message {
            past_account: Some(id(PAST)),
            order_key: payload::local_order_key(order, name),
            ..message(name, SHARED, PAST, ANNA, at)
        };
        store.insert_message(&m, None).unwrap();
    }
    let into = boryas(in_memory());
    let Handed { offer, .. } = Handover::new().hand_over(&store, &into, false);
    assert_eq!(
        (offer.first_message_ms, offer.last_message_ms),
        (500, 6_500)
    );
    assert!(transcript(&into, "with-anna").contains(&"late".to_owned()));

    let hers = store.message("hers").unwrap().unwrap();
    assert!(hers.is_sent_by_me && hers.transcript_text.is_some());
    let MessageExport::Record { record, .. } = project::export_shared_message(&hers, &id(ANNA))
    else {
        panic!("a text is a record");
    };
    let record = MessageRecord::decode(&record).unwrap();
    assert!(!record.is_sent_by_me);
    assert_eq!(
        (record.transcript_text, record.transcript_language),
        (String::new(), String::new())
    );
    assert_eq!(record.transcript_generated_at_unix, 0);
}

/// The first record comes alone. One that brings a message along would be written, or lost, before
/// the answer.
#[test]
fn a_message_beside_the_first_record_is_refused() {
    let into = boryas(in_memory());
    let pair = Handover::new();
    let mut sender = Sender::shared_chat(&pair.anna, USER, &pair.borya.peer(), &SECRET).unwrap();
    let mut import = pair.take();
    let reply = pair
        .read(&mut import, &into, sender.first_frame(), true)
        .unwrap();
    sender.accept_reply(&reply).unwrap();
    // The sender's own rules set aside: it writes on as if the answer were there.
    sender.state = SenderState::Streaming;
    let mut out = Vec::new();
    let manifest = Lie::default().manifest(sender.snapshot_id());
    sender
        .push_record(record_type::MANIFEST, &manifest, &mut out)
        .unwrap();
    let row = said("one", PAST, ANNA, 10).encode();
    sender
        .push_record(record_type::MESSAGE, &row, &mut out)
        .unwrap();
    sender.finish(&mut out).unwrap();
    assert!(matches!(
        pair.read(&mut import, &into, &out, true),
        Err(ImportError::History(HistoryFailure::Malformed))
    ));
    assert_eq!(transcript(&into, "with-anna"), ["since"]);
}

/// A chat that never went on, and one that holds nothing but what was said since.
#[test]
fn a_chat_with_nothing_past_is_not_handed_over() {
    let store = boryas(in_memory());
    for chat in ["with-anna", "no-such-chat"] {
        assert!(matches!(
            SharedChat::of(&store, USER, chat),
            Err(ExportError::NothingToShare)
        ));
    }
    let none = shared_chat::size(&store, USER, "with-anna", &place(), &HashMap::new()).unwrap();
    assert_eq!(none, SharedChatSize::default());
}

/// Longer than a page on both ends, and by turns with two past accounts: the count, the times and
/// the removal see all of it.
#[test]
fn a_long_chat_with_two_past_accounts_comes_over_whole() {
    const EARLIER: [u8; 16] = [6; 16];
    let (from, into) = (annas(in_memory()), boryas(in_memory()));
    for i in 0..450i64 {
        let past = if i % 2 == 0 { PAST } else { EARLIER };
        let m = Message {
            past_account: Some(id(past)),
            ..message(&format!("m{i:03}"), SHARED, past, ANNA, 10_000 - i)
        };
        from.insert_message(&m, None).unwrap();
    }
    let Handed { offer, got, .. } = Handover::new().hand_over(&from, &into, false);
    assert_eq!(offer.messages, 453);
    assert_eq!(
        (offer.first_message_ms, offer.last_message_ms),
        (1_000, 10_000)
    );
    let mut past = offer.past_accounts.clone();
    past.sort();
    assert_eq!(past, [id(PAST), id(EARLIER)]);
    assert_eq!(got.messages_added, 453);
    let removed = shared_chat::remove_copy(&into, "with-anna", &id(ANNA)).unwrap();
    assert_eq!(removed.messages, 453);
    assert_eq!(removed.media, [PHOTO]);
}
