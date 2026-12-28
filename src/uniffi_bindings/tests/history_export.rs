use super::{history_peer, named_core};
use crate::{
    DeviceCertKeys, DeviceCheck, HistoryContents, HistoryError, HistoryExport, HistoryExportError,
    HistoryExportStep, HistoryMediaElsewhere, HistoryStatus, HistoryTarget, LocalStore,
    OfferedPeerDevice, OrchestratorCore, history_max_blob_bytes, history_qr_fingerprint,
    history_reply_len, read_device_check_qr,
};
use construct_store::{Chat, Contact, Message, payload};
use std::sync::Arc;

const ACCOUNT: [u8; 16] = [0x31; 16];
const PEER: &str = "29292929-2929-2929-2929-292929292929";
const PHOTO: &str = "00000000-0000-4000-8000-000000000078";

fn listed(core: &OrchestratorCore, id: &str) -> OfferedPeerDevice {
    let keys = history_peer(core);
    OfferedPeerDevice {
        device_id: id.into(),
        keys: DeviceCertKeys {
            identity_public: keys.identity_public,
            verifying_key: Vec::new(),
            hybrid_public: keys.hybrid_public,
            hybrid_binding: Vec::new(),
        },
        certificate: None,
    }
}

fn pin(core: &OrchestratorCore) -> Option<Vec<u8>> {
    let keys = history_peer(core);
    Some(history_qr_fingerprint(
        keys.identity_public,
        keys.hybrid_public,
    ))
}

struct Pair {
    old: (Arc<OrchestratorCore>, String),
    new: (Arc<OrchestratorCore>, String),
}

impl Pair {
    fn new() -> Self {
        Self {
            old: named_core(),
            new: named_core(),
        }
    }

    fn target(&self, pins: Option<Vec<u8>>) -> HistoryTarget {
        let (new, id) = &self.new;
        let account = vec![listed(new, id)];
        let prekey = new.current_kyber_spk_upload().unwrap().unwrap();
        HistoryTarget {
            device_id: id.clone(),
            account,
            pins,
            kyber_prekey_id: prekey.key_id,
            kyber_prekey_public: prekey.public_key,
            kyber_prekey_created_at: prekey.created_at,
            kyber_prekey_hybrid_signature: prekey.hybrid_signature,
        }
    }

    fn export(
        &self,
        store: Arc<LocalStore>,
        to_file: bool,
        contents: HistoryContents,
        target: HistoryTarget,
        media_key: Vec<u8>,
    ) -> Result<Arc<HistoryExport>, HistoryExportError> {
        let elsewhere = vec![HistoryMediaElsewhere {
            media_id: PHOTO.into(),
            byte_len: 5,
        }];
        self.old.0.history_export(
            store,
            ACCOUNT.to_vec(),
            to_file,
            contents,
            target,
            media_key,
            None,
            elsewhere,
        )
    }
}

/// A store with one message naming a photo only the platform has.
fn store() -> Arc<LocalStore> {
    use crate::protobuf_wire::FieldWriter;
    let mut media = FieldWriter::default();
    media.bytes(13, PHOTO.as_bytes());
    let mut content = FieldWriter::default();
    content.always_bytes(2, &media.out);
    let store = LocalStore::in_memory(vec![0x42; 32]).unwrap();
    store
        .with_open(|s| {
            s.insert_contact(&Contact {
                id: PEER.into(),
                ..Default::default()
            })?;
            s.insert_chat(&Chat {
                id: "a-chat".into(),
                peer_id: PEER.into(),
                ..Default::default()
            })?;
            s.insert_message(
                &Message {
                    id: "with-a-photo".into(),
                    chat_id: "a-chat".into(),
                    from_user_id: PEER.into(),
                    to_user_id: "31313131-3131-3131-3131-313131313131".into(),
                    body: payload::encode(payload::kind::MESSAGE_CONTENT, &content.out),
                    order_key: "a".into(),
                    ..Default::default()
                },
                None,
            )?;
            Ok::<_, crate::local_store_bindings::LocalStoreError>(())
        })
        .unwrap();
    Arc::new(store)
}

/// The loop a platform runs, over the network, with the receiving core at the other end.
#[test]
fn an_export_answers_every_step_of_the_platforms_loop() {
    let pair = Pair::new();
    let (from, into) = (
        store(),
        Arc::new(LocalStore::in_memory(vec![1; 32]).unwrap()),
    );
    let target = pair.target(pin(&pair.new.0));
    let export = pair
        .export(
            from,
            false,
            HistoryContents::Transcript,
            target,
            vec![9; 32],
        )
        .unwrap();
    let import = pair
        .new
        .0
        .clone()
        .history_import(
            into.clone(),
            ACCOUNT.to_vec(),
            false,
            pin(&pair.old.0),
            vec![9; 32],
            None,
            100,
        )
        .unwrap();
    let mut reply = None;
    loop {
        let mut bytes = match export.next().unwrap() {
            HistoryExportStep::Write { data } => data,
            HistoryExportStep::AwaitReply => {
                let reply: Vec<u8> = reply.take().unwrap();
                assert_eq!(reply.len(), history_reply_len() as usize);
                export.accept_reply(reply).unwrap();
                continue;
            }
            HistoryExportStep::AwaitConsent => panic!("our own history asks nobody"),
            HistoryExportStep::NeedMedia { media_id } => panic!("{media_id} is not sent now"),
            HistoryExportStep::Done => break,
        };
        while !bytes.is_empty() {
            let rest = bytes.split_off(import.need().unwrap() as usize);
            if let HistoryStatus::AwaitKeys { sender_device_id } = import.feed(bytes).unwrap() {
                assert_eq!(sender_device_id, pair.old.1);
                let account = vec![listed(&pair.old.0, &pair.old.1)];
                reply = import.accept_sender(account).unwrap();
            }
            bytes = rest;
        }
    }
    assert_eq!(import.end_of_input().unwrap().messages_added, 1);
    assert_eq!(export.summary().messages, 1);
    assert!(into.message("with-a-photo".into()).unwrap().is_some());
}

/// A file the platform reads itself is asked for by id and goes out as it was given.
#[test]
fn an_export_asks_for_what_only_the_platform_has() {
    let pair = Pair::new();
    let target = pair.target(pin(&pair.new.0));
    let export = pair
        .export(store(), true, HistoryContents::All, target, vec![9; 32])
        .unwrap();
    let mut asked = Vec::new();
    loop {
        match export.next().unwrap() {
            HistoryExportStep::Write { .. } => {}
            HistoryExportStep::AwaitConsent => panic!("our own history asks nobody"),
            HistoryExportStep::AwaitReply => panic!("a file has no reply"),
            HistoryExportStep::NeedMedia { media_id } => {
                asked.push(media_id);
                export.supply_media(Some(vec![7; 5])).unwrap();
            }
            HistoryExportStep::Done => break,
        }
    }
    assert_eq!(asked, [PHOTO]);
    let summary = export.summary();
    assert_eq!((summary.media, summary.media_bytes_sent), (1, 5));
    assert_eq!(history_max_blob_bytes(), 536_870_912 - 4096);
}

#[test]
fn an_export_names_what_stopped_it() {
    let pair = Pair::new();
    let start = |store, target, key| {
        pair.export(store, true, HistoryContents::Transcript, target, key)
            .map(|_| ())
    };
    let protocol = |reason| Err(HistoryExportError::Protocol { reason });
    assert_eq!(
        start(store(), pair.target(None), vec![9; 32]),
        protocol(HistoryError::QrPinAbsent)
    );
    let pinned = || pair.target(pin(&pair.new.0));
    let mut nobody = pinned();
    nobody.account.clear();
    assert_eq!(
        start(store(), nobody, vec![9; 32]),
        Err(HistoryExportError::UnknownReceiver)
    );
    assert_eq!(
        start(store(), pinned(), vec![9; 31]),
        Err(HistoryExportError::Storage)
    );
    let wiped = store();
    let export = pair
        .export(
            wiped.clone(),
            true,
            HistoryContents::Transcript,
            pinned(),
            vec![9; 32],
        )
        .unwrap();
    wiped.wipe().unwrap();
    assert!(matches!(
        export.next(),
        Err(HistoryExportError::StoreClosed)
    ));
    assert_eq!(
        start(wiped, pinned(), vec![9; 32]),
        Err(HistoryExportError::StoreClosed)
    );
}

/// The new device shows its code, the old one scans it, and only then does its history go there.
/// Mutations that redden it: the code carries another device's keys; `pins` do not reach the caller.
#[test]
fn a_scanned_check_code_lets_the_history_go() {
    let pair = Pair::new();
    let (old, new) = (&pair.old.0, &pair.new.0);
    let account = || vec![listed(new, &pair.new.1), listed(old, &pair.old.1)];
    let code =
        |core: &OrchestratorCore| read_device_check_qr(core.device_check_qr().unwrap()).unwrap();
    let check = |code| old.check_own_device(code, account(), Some(vec![5; 32]));

    let DeviceCheck::Known { pins } = check(code(new)).unwrap() else {
        panic!("the device the account lists is known");
    };
    assert_eq!(pins, [vec![5; 32], pin(new).unwrap()].concat());
    let send = |pins| {
        let target = pair.target(pins);
        pair.export(
            store(),
            true,
            HistoryContents::Transcript,
            target,
            vec![9; 32],
        )
        .map(|_| ())
    };
    assert!(send(Some(vec![5; 32])).is_err());
    send(Some(pins)).unwrap();

    assert!(matches!(check(code(old)), Ok(DeviceCheck::ThisDevice)));
    assert!(matches!(
        old.check_own_device(code(new), vec![], None),
        Ok(DeviceCheck::NotListed)
    ));
    let mut other = code(new);
    other.fingerprint[0] ^= 1;
    assert!(matches!(check(other), Ok(DeviceCheck::OtherKeys)));
    let mut short = code(new);
    short.fingerprint.pop();
    assert!(matches!(check(short), Err(HistoryError::Malformed)));
}
