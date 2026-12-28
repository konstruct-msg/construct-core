use super::import::*;
use super::*;
use crate::crypto::device_certificate::OfferedDevice;
use crate::crypto::kyber_prekey_auth::kyber_prekey_sign_message_v2;
use crate::history::MAX_BLOB_BYTES;
use crate::history::export::{Contents, Export, ExportError, ExportSummary, Next, Prekey, Target};
use crate::history::import::{Import, ImportSummary};
use crate::history::media_place::MediaPlace;
use crate::history::records;
use crate::protobuf_wire::FieldWriter;
use construct_store::sealed_file::{HEADER_LEN, media_context, seal};
use construct_store::{CallRecord, Chat, Contact, Message, Reaction, Store, delivery, payload};
use std::collections::HashMap;
use std::path::Path;

const SIGNED_AT: u64 = 1_800_000_000;
const PEER_CHAT_2: &str = "second-chat";

fn media_id(n: u8) -> String {
    format!("00000000-0000-4000-8000-0000000000{n:02x}")
}

/// Two devices of the account; `old` linked `new`, so its certificate is in the directory.
struct Pair {
    old: TestDevice,
    new: TestDevice,
    prekey_signature: Vec<u8>,
}

impl Pair {
    fn new() -> Self {
        let (old, new) = (TestDevice::new(1), TestDevice::new(7));
        let message = kyber_prekey_sign_message_v2(SIGNED_AT, &new.kyber_public);
        let prekey_signature = new.sign_hybrid(&message).unwrap();
        Self {
            old,
            new,
            prekey_signature,
        }
    }

    fn certified(&self) -> [Listed; 2] {
        [
            Listed::new(&self.old, None),
            Listed::new(&self.new, Some(&self.old)),
        ]
    }

    /// An export to `new`, with `change` made to what the directory and the link say of it.
    fn export_to(
        &self,
        listed: &[Listed],
        source: Source,
        contents: Contents,
        media: (MediaPlace, HashMap<String, u64>),
        change: impl FnOnce(&mut Target<'_>),
    ) -> Result<Export, ExportError> {
        let account: Vec<OfferedDevice<'_>> = listed.iter().map(Listed::view).collect();
        let id = hex::encode(device_id_raw(&self.new.identity_public().unwrap()));
        let mut target = Target {
            device_id: &id,
            account: &account,
            held: Pins::Devices(vec![]),
            prekey: Prekey {
                id: self.new.kyber_id,
                public: &self.new.kyber_public,
                created_at: SIGNED_AT,
                hybrid_signature: &self.prekey_signature,
            },
        };
        change(&mut target);
        let (place, elsewhere) = media;
        Export::new(&self.old, source, USER, contents, &target, place, elsewhere)
    }

    fn export(&self, source: Source, contents: Contents) -> Export {
        self.export_with(source, contents, place(), &[])
    }

    fn export_with(
        &self,
        source: Source,
        contents: Contents,
        place: MediaPlace,
        elsewhere: &[(&str, u64)],
    ) -> Export {
        let elsewhere = elsewhere
            .iter()
            .map(|(id, len)| (id.to_string(), *len))
            .collect();
        let listed = self.certified();
        self.export_to(&listed, source, contents, (place, elsewhere), |_| {})
            .unwrap()
    }

    /// `from`'s history carried into `into`, the way two apps would do it.
    fn carry(&self, mut export: Export, from: &Store, into: &Store) -> Carried {
        self.carry_supplying(&mut export, from, into, |id| panic!("nobody has {id}"))
    }

    fn carry_supplying(
        &self,
        export: &mut Export,
        from: &Store,
        into: &Store,
        mut supply: impl FnMut(&str) -> Option<Vec<u8>>,
    ) -> Carried {
        // What the file or socket starts with tells the two apart.
        let mut import = None;
        let (mut input, mut at) = (Vec::new(), 0);
        let mut reply: Option<Vec<u8>> = None;
        let mut longest = 0;
        loop {
            match export.next(from).unwrap() {
                Next::Write(bytes) => {
                    longest = longest.max(bytes.len());
                    input.extend(bytes);
                }
                Next::AwaitReply => export.accept_reply(&reply.take().unwrap()).unwrap(),
                Next::NeedMedia { media_id } => {
                    export.supply_media(supply(&media_id)).unwrap();
                }
                Next::AwaitConsent => panic!("our own history asks nobody"),
                Next::Done => break,
            }
            let import = import.get_or_insert_with(|| {
                let source = if input.starts_with(b"CTHF") {
                    Source::File
                } else {
                    Source::Nearby
                };
                let held = Pins::Devices(vec![fingerprint(&self.old)]);
                Import::new(source, USER, held, place(), 12_345)
            });
            while import.need().unwrap() > 0 && at + import.need().unwrap() <= input.len() {
                let end = at + import.need().unwrap();
                let status = import.feed(into, &input[at..end]).unwrap();
                at = end;
                if let Status::AwaitKeys { .. } = status {
                    let listed = Listed::new(&self.old, None);
                    reply = import.accept_sender(&self.new, &[listed.view()]).unwrap();
                }
            }
        }
        assert_eq!(at, input.len(), "every byte was read");
        let mut import = import.unwrap();
        import.end_of_input().unwrap();
        Carried {
            sent: export.summary().clone(),
            received: import.summary().clone(),
            longest,
        }
    }
}

struct Carried {
    sent: ExportSummary,
    received: ImportSummary,
    longest: usize,
}

fn text(id: &str, order: &str) -> Message {
    Message {
        id: id.into(),
        chat_id: CHAT.into(),
        from_user_id: records::dashed(&PEER).unwrap(),
        to_user_id: records::dashed(&USER).unwrap(),
        body: payload::encode(payload::kind::TEXT, id.as_bytes()),
        timestamp: 1_000,
        order_key: order.into(),
        delivery_status: delivery::DELIVERED,
        ..Default::default()
    }
}

fn ours(id: &str, order: &str, status: i16) -> Message {
    Message {
        from_user_id: records::dashed(&USER).unwrap(),
        to_user_id: records::dashed(&PEER).unwrap(),
        is_sent_by_me: true,
        delivery_status: status,
        ..text(id, order)
    }
}

/// A message naming a photo, with the key its server blob opens with.
fn with_photo(id: &str, order: &str, media_id: &str, key: &[u8]) -> Message {
    let mut media = FieldWriter::default();
    media.bytes(3, key);
    media.bytes(6, b"image/jpeg");
    media.bytes(13, media_id.as_bytes());
    let mut content = FieldWriter::default();
    content.always_bytes(2, &media.out);
    Message {
        body: payload::encode(payload::kind::MESSAGE_CONTENT, &content.out),
        ..text(id, order)
    }
}

fn hold(store: &Store, messages: &[Message]) {
    for m in messages {
        store.insert_message(m, None).unwrap();
    }
}

fn put_sealed(dir: &Path, id: &str, clear: &[u8]) {
    let sealed = seal(clear, &MEDIA_KEY, &media_context(id)).unwrap();
    std::fs::create_dir_all(dir.join("media")).unwrap();
    std::fs::write(dir.join("media").join(id), sealed).unwrap();
}

fn reaction(target: &str) -> Reaction {
    Reaction {
        target_message_id: target.into(),
        reactor_user_id: records::dashed(&PEER).unwrap(),
        emoji: "👍".into(),
        timestamp_ms: 50,
        received_at: Some(51),
    }
}

/// Everything a store holds, into a file and out of it on the other device.
#[test]
fn a_store_comes_out_of_a_file_as_it_was() {
    let (from_dir, into_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let from = on_disk(&from_dir);
    let own = records::dashed(&USER).unwrap();
    let other = records::dashed(&OTHER_PEER).unwrap();
    for contact in [
        Contact {
            id: own,
            display_name: "this very account".into(),
            ..Default::default()
        },
        Contact {
            id: other.clone(),
            display_name: "Second".into(),
            is_contact: true,
            ..Default::default()
        },
    ] {
        from.insert_contact(&contact).unwrap();
    }
    from.insert_chat(&Chat {
        id: PEER_CHAT_2.into(),
        peer_id: other.clone(),
        is_pinned: true,
        ..Default::default()
    })
    .unwrap();
    let second = Message {
        chat_id: PEER_CHAT_2.into(),
        from_user_id: other.clone(),
        ..text("in-the-second", "c")
    };
    hold(
        &from,
        &[
            text("THEIRS", "a"),
            ours("mine", "b", delivery::DELIVERED),
            second,
            with_photo("photo", "d", MEDIA, &[]),
        ],
    );
    from.upsert_reaction(&reaction("THEIRS")).unwrap();
    for (id, at) in [("one", 9_000), ("two", 3_000)] {
        from.upsert_call(&CallRecord {
            id: id.into(),
            peer_user_id: other.clone(),
            started_at: Some(at),
            ..Default::default()
        })
        .unwrap();
    }
    let clear: Vec<u8> = (0..200_000u32).map(|i| i as u8).collect();
    put_sealed(from_dir.path(), MEDIA, &clear);

    let into = Store::open(into_dir.path().join("construct.db"), &[17; 32]).unwrap();
    let pair = Pair::new();
    let carried = pair.carry(pair.export(Source::File, Contents::All), &from, &into);

    let total = clear.len() as u64;
    assert_eq!(
        carried.sent,
        ExportSummary {
            messages: 4,
            reactions: 1,
            calls: 2,
            media: 1,
            media_bytes_total: total,
            media_bytes_sent: total,
            ..Default::default()
        }
    );
    let got = &carried.received;
    assert_eq!((got.messages_added, got.reactions_added), (4, 1));
    assert_eq!((got.calls_added, got.media_added), (2, 1));
    assert_eq!((got.records_skipped, got.media_refused), (0, 0));
    assert_eq!(got.media_bytes_total, total);
    assert!(!got.media_follows);

    assert_eq!(opened(&into_dir, MEDIA), clear);
    let mine = into.message("mine").unwrap().unwrap();
    assert!(mine.is_sent_by_me);
    assert!(into.message("theirs").unwrap().is_some());
    let chat = into.chat_for_peer(&other).unwrap().unwrap();
    assert!(chat.is_pinned);
    let moved = into.message("in-the-second").unwrap().unwrap();
    assert_eq!(moved.chat_id, chat.id);
    assert_eq!(
        into.contact(&other).unwrap().unwrap().display_name,
        "Second"
    );
    let names: Vec<_> = into
        .every_contact(None)
        .unwrap()
        .into_iter()
        .map(|c| c.display_name)
        .collect();
    assert!(!names.contains(&"this very account".into()));
    assert_eq!(into.reactions("theirs").unwrap().len(), 1);
    assert_eq!(into.calls(10).unwrap().len(), 2);
}

/// Pages meet without a gap or a repeat, and each step hands out one page at most.
#[test]
fn a_long_history_goes_page_by_page() {
    let (from, into) = (store(), store());
    let messages: Vec<_> = (0..401)
        .map(|i| Message {
            body: payload::encode(payload::kind::TEXT, &[b'x'; 1_000]),
            ..text(&format!("m{i:03}"), &format!("{i:03}"))
        })
        .collect();
    hold(&from, &messages);
    let pair = Pair::new();
    let carried = pair.carry(
        pair.export(Source::File, Contents::Transcript),
        &from,
        &into,
    );
    assert_eq!(carried.sent.messages, 401);
    assert_eq!(carried.received.messages_added, 401);
    assert_eq!(into.message_count().unwrap(), 401);
    assert!(carried.longest < 300_000, "{} at once", carried.longest);
}

/// Over the network the chats come first and the files in a transfer of their own.
#[test]
fn the_files_follow_the_chats_over_the_network() {
    let (from_dir, into_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (from, into) = (on_disk(&from_dir), on_disk(&into_dir));
    hold(&from, &[with_photo("photo", "a", MEDIA, &[])]);
    put_sealed(from_dir.path(), MEDIA, b"a photo");
    let pair = Pair::new();

    let chats = pair.carry(
        pair.export(Source::Nearby, Contents::Transcript),
        &from,
        &into,
    );
    assert_eq!((chats.sent.messages, chats.sent.media), (1, 0));
    assert_eq!(chats.sent.media_missing, 0);
    assert!(chats.received.media_follows);
    assert_eq!(chats.received.messages_added, 1);

    let files = pair.carry(pair.export(Source::Nearby, Contents::Media), &from, &into);
    assert_eq!((files.sent.messages, files.sent.media), (0, 1));
    assert!(!files.received.media_follows);
    assert_eq!(
        (files.received.media_added, files.received.media_refused),
        (1, 0)
    );
    assert_eq!(opened(&into_dir, MEDIA), b"a photo");
}

/// A skip is one signed frame. It gives nothing away, so it goes to a device nobody vouches for.
#[test]
fn a_skip_is_one_frame_and_never_a_file() {
    let pair = Pair::new();
    let listed = [Listed::new(&pair.new, None)];
    let start = |source, contents| {
        pair.export_to(&listed, source, contents, (place(), HashMap::new()), |_| {})
    };
    let (from, into) = (store(), store());
    hold(&from, &[text("kept", "a")]);
    let carried = pair.carry(start(Source::Nearby, Contents::Skip).unwrap(), &from, &into);
    assert_eq!(carried.sent, ExportSummary::default());
    assert_eq!(carried.received.messages_added, 0);
    assert!(carried.received.pins.is_some());
    assert!(matches!(
        start(Source::File, Contents::Skip),
        Err(ExportError::History(HistoryFailure::Malformed))
    ));
    assert!(matches!(
        start(Source::Nearby, Contents::Transcript),
        Err(ExportError::History(HistoryFailure::QrPinAbsent))
    ));
}

/// What the other device could not take, or would show as something it is not, stays and is
/// counted; the rest arrives.
#[test]
fn rows_that_cannot_travel_are_counted_and_the_rest_arrives() {
    let (from, into) = (store(), store());
    from.insert_contact(&Contact {
        id: "not-an-account".into(),
        ..Default::default()
    })
    .unwrap();
    from.insert_chat(&Chat {
        id: "broken".into(),
        peer_id: "not-an-account".into(),
        ..Default::default()
    })
    .unwrap();
    from.upsert_call(&CallRecord {
        id: "broken".into(),
        peer_user_id: "not-an-account".into(),
        ..Default::default()
    })
    .unwrap();
    let in_broken = Message {
        chat_id: "broken".into(),
        from_user_id: "not-an-account".into(),
        ..text("from-nobody", "g")
    };
    let never_read = Message {
        body: Vec::new(),
        ..text("never-read", "h")
    };
    let control = Message {
        content_type: 10,
        ..text("control", "i")
    };
    hold(
        &from,
        &[
            text("arrives", "a"),
            ours("sent", "b", delivery::SENT),
            ours("sending", "c", delivery::SENDING),
            ours("queued", "d", delivery::QUEUED),
            ours("failed", "e", delivery::FAILED),
            in_broken,
            never_read,
            control,
        ],
    );
    from.upsert_reaction(&reaction("arrives")).unwrap();
    from.upsert_reaction(&reaction("never-read")).unwrap();

    let pair = Pair::new();
    let carried = pair.carry(
        pair.export(Source::File, Contents::Transcript),
        &from,
        &into,
    );
    assert_eq!(
        carried.sent,
        ExportSummary {
            messages: 2,
            reactions: 1,
            messages_unsent: 3,
            messages_unreadable: 1,
            rows_invalid: 4,
            ..Default::default()
        }
    );
    assert_eq!(carried.received.messages_added, 2);
    assert_eq!(carried.received.reactions_missing_message, 0);
}

/// Android's server blobs open with the key in the message, the platform supplies what only it can
/// read, and a file that is gone or damaged ends nothing.
#[test]
fn media_come_from_every_place_that_has_them() {
    let (from_dir, into_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (from, into) = (on_disk(&from_dir), on_disk(&into_dir));
    let cache = from_dir.path().join("cache");
    std::fs::create_dir_all(&cache).unwrap();
    let [cached, damaged, saved, supplied, gone, absent] =
        std::array::from_fn(|i| media_id(0xa0 + i as u8));

    let long = vec![3; 300_000];
    let blob = crate::media::seal_media(&long).unwrap();
    std::fs::write(cache.join(&cached), &blob.blob).unwrap();
    // The second chunk does not open: found before a byte of it was announced.
    for id in [&damaged, &saved] {
        put_sealed(from_dir.path(), id, &vec![4; 100_000]);
        let path = from_dir.path().join("media").join(id);
        let mut sealed = std::fs::read(&path).unwrap();
        sealed[HEADER_LEN + 70_000] ^= 1;
        std::fs::write(&path, sealed).unwrap();
    }
    let copy = crate::media::seal_media(b"the cached copy").unwrap();
    std::fs::write(cache.join(&saved), &copy.blob).unwrap();

    hold(
        &from,
        &[
            // Named in capitals: Android names its files in lower case.
            with_photo("1", "a", &cached.to_uppercase(), &blob.key),
            with_photo("2", "b", &damaged, &[]),
            with_photo("3", "c", &saved, &copy.key),
            with_photo("4", "d", &supplied, &[]),
            with_photo("5", "e", &gone, &[]),
            with_photo("6", "f", &absent, &[]),
            with_photo("7", "g", "local-not-uploaded", &[]),
        ],
    );
    let pair = Pair::new();
    let place = MediaPlace::new(&MEDIA_KEY, Some(cache)).unwrap();
    let elsewhere = [(supplied.as_str(), 8), (gone.as_str(), 8)];
    let mut export = pair.export_with(Source::File, Contents::All, place, &elsewhere);
    let carried = pair.carry_supplying(&mut export, &from, &into, |id| {
        (id == supplied).then(|| b"original".to_vec())
    });
    assert_eq!((carried.sent.media, carried.sent.media_missing), (3, 3));
    assert_eq!(carried.received.media_added, 3);
    assert_eq!(carried.received.media_refused, 0);
    assert_eq!(opened(&into_dir, &cached.to_uppercase()), long);
    assert_eq!(opened(&into_dir, &saved), b"the cached copy");
    assert_eq!(opened(&into_dir, &supplied), b"original");
    assert_eq!(carried.sent.media_bytes_sent, 300_000 + 15 + 8);
    assert!(carried.sent.media_bytes_total >= carried.sent.media_bytes_sent);
    // A chunk of the stream at a time, not the whole file.
    assert!(carried.longest < 150_000, "{} at once", carried.longest);
}

/// The smallest file goes first, one file goes once however many messages name it, and one over
/// what a record carries does not go.
#[test]
fn files_go_smallest_first_and_once() {
    let dir = tempfile::tempdir().unwrap();
    let from = on_disk(&dir);
    let [big, small, middle, huge] = std::array::from_fn(|i| media_id(0xb0 + i as u8));
    put_sealed(dir.path(), &big, &[1; 3_000]);
    put_sealed(dir.path(), &small, &[1; 10]);
    put_sealed(dir.path(), &middle, &[1; 2_000]);
    std::fs::File::create(dir.path().join("media").join(&huge))
        .unwrap()
        .set_len(MAX_BLOB_BYTES + 1_000_000)
        .unwrap();
    // The files are named on the second page of messages.
    let before: Vec<_> = (0..200)
        .map(|i| text(&format!("m{i:03}"), &format!("0{i:03}")))
        .collect();
    hold(&from, &before);
    hold(
        &from,
        &[
            with_photo("1", "a", &big, &[]),
            with_photo("2", "b", &small, &[]),
            with_photo("3", "c", &middle, &[]),
            with_photo("4", "d", &huge, &[]),
            with_photo("5", "e", &small, &[]),
        ],
    );
    let pair = Pair::new();
    let mut export = pair.export(Source::File, Contents::Media);
    let mut sent = Vec::new();
    while export.next(&from).unwrap() != Next::Done {
        let so_far = export.summary().media_bytes_sent;
        if sent.last() != Some(&so_far) {
            sent.push(so_far);
        }
    }
    assert_eq!(sent, [0, 10, 2_010, 5_010]);
    let summary = export.summary();
    assert_eq!((summary.media, summary.media_too_large), (3, 1));
    assert_eq!(
        (summary.media_missing, summary.media_bytes_total),
        (0, 5_010)
    );
}

/// The whole transcript goes only to a device the QR or a certificate vouches for, sealed to a
/// prekey that device signed.
#[test]
fn history_goes_to_a_vouched_device_only() {
    let pair = Pair::new();
    let start = |listed: &[Listed], change: &dyn Fn(&mut Target<'_>)| {
        let media = (place(), HashMap::new());
        pair.export_to(listed, Source::Nearby, Contents::Transcript, media, change)
            .map(|_| ())
    };
    let refused = |outcome: Result<(), ExportError>, why| match outcome {
        Err(ExportError::History(failure)) => assert_eq!(failure, why),
        other => panic!("{other:?} instead of {why}"),
    };
    let unsigned = [Listed::new(&pair.old, None), Listed::new(&pair.new, None)];

    start(&pair.certified(), &|_| {}).unwrap();
    let pinned = Pins::Devices(vec![fingerprint(&pair.new)]);
    start(&unsigned, &|t| t.held = pinned.clone()).unwrap();

    refused(start(&unsigned, &|_| {}), HistoryFailure::QrPinAbsent);
    // Enough to receive on, not to send everything on.
    refused(
        start(&unsigned, &|t| t.held = Pins::DirectoryOnly),
        HistoryFailure::QrPinAbsent,
    );
    let stranger = Pins::Devices(vec![[9; 32]]);
    refused(
        start(&unsigned, &|t| t.held = stranger.clone()),
        HistoryFailure::QrPinMismatch,
    );
    assert!(matches!(
        start(&pair.certified()[..1], &|_| {}),
        Err(ExportError::UnknownReceiver)
    ));
    refused(
        start(&pair.certified(), &|t| t.prekey.created_at += 1),
        HistoryFailure::SignatureInvalid,
    );
    refused(
        start(&pair.certified(), &|t| t.prekey.hybrid_signature = &[]),
        HistoryFailure::SignatureInvalid,
    );
    refused(
        start(&pair.certified(), &|t| t.prekey.public = &[]),
        HistoryFailure::NoHybridKey,
    );
}

/// An export that failed says so on every later call, never `Done`: a stream cut short must not
/// pass for a whole one.
#[test]
fn a_failed_export_stays_stopped() {
    let pair = Pair::new();
    let from = store();
    let mut export = pair.export(Source::Nearby, Contents::Transcript);
    // Neither call belongs here yet, and neither harms the export.
    assert!(export.accept_reply(&[0; 8]).is_err());
    assert!(export.supply_media(None).is_err());
    assert!(matches!(export.next(&from).unwrap(), Next::Write(b) if !b.is_empty()));
    assert_eq!(export.next(&from).unwrap(), Next::AwaitReply);
    assert_eq!(export.next(&from).unwrap(), Next::AwaitReply);
    assert!(export.accept_reply(&[0; frames::REPLY_LEN]).is_err());
    for _ in 0..2 {
        assert!(matches!(export.next(&from), Err(ExportError::Stopped)));
    }
    assert_eq!(export.summary().media_missing, 0);
}
