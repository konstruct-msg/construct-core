use super::{history_peer, named_core};
use crate::{
    DeviceCertKeys, HistoryExportError, HistoryExportStep, HistoryImportError, HistoryStatus,
    HistoryTarget, LocalStore, OfferedPeerDevice, OrchestratorCore, SharedChatOffer,
    SharedChatSize, history_consent_len, history_reply_len, message_is_closed, read_take_chat_qr,
    shared_chat_size,
};
use construct_store::{Chat, Contact, Message, delivery, payload};
use std::sync::Arc;

const ANNA: [u8; 16] = [0x41; 16];
const ANNA_ID: &str = "41414141-4141-4141-4141-414141414141";
const PAST_ID: &str = "42424242-4242-4242-4242-424242424242";
const NEW: [u8; 16] = [0x43; 16];
const NEW_ID: &str = "43434343-4343-4343-4343-434343434343";
const MEDIA_KEY: [u8; 32] = [9; 32];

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

fn store(contacts: &[&str], peer: &str) -> Arc<LocalStore> {
    let store = LocalStore::in_memory(vec![0x42; 32]).unwrap();
    store
        .with_open(|s| {
            for id in contacts {
                s.insert_contact(&Contact {
                    id: (*id).into(),
                    ..Default::default()
                })?;
            }
            s.insert_chat(&Chat {
                id: "the-chat".into(),
                peer_id: peer.into(),
                ..Default::default()
            })?;
            Ok::<_, crate::local_store_bindings::LocalStoreError>(())
        })
        .unwrap();
    Arc::new(store)
}

/// Both platforms' loops against each other, from the code on one screen to the copy in the other
/// store and out of it again.
#[test]
fn a_contact_hands_a_chat_over_through_the_bindings() {
    let ((anna, anna_id), (borya, borya_id)) = (named_core(), named_core());
    let from = store(&[PAST_ID, NEW_ID], PAST_ID);
    from.with_open(|s| {
        s.insert_message(
            &Message {
                id: "hers".into(),
                chat_id: "the-chat".into(),
                from_user_id: ANNA_ID.into(),
                to_user_id: PAST_ID.into(),
                is_sent_by_me: true,
                timestamp: 1_000,
                order_key: "a".into(),
                delivery_status: delivery::DELIVERED,
                body: payload::encode(payload::kind::TEXT, b"hello"),
                ..Default::default()
            },
            None,
        )?;
        s.continue_chat("the-chat", NEW_ID, 5)?;
        Ok::<_, crate::local_store_bindings::LocalStoreError>(())
    })
    .unwrap();
    let into = store(&[ANNA_ID], ANNA_ID);

    let chat = || (from.clone(), ANNA.to_vec(), "the-chat".to_string());
    let (s, user, id) = chat();
    assert_eq!(
        shared_chat_size(s, user, id, MEDIA_KEY.to_vec(), None, vec![]).unwrap(),
        SharedChatSize {
            messages: 1,
            first_message_ms: 1_000,
            last_message_ms: 1_000,
            media: 0,
            media_bytes: 0,
        }
    );

    let text = borya.take_chat_qr().unwrap();
    assert_ne!(text, borya.take_chat_qr().unwrap(), "a secret of its own");
    let code = read_take_chat_qr(text.clone()).unwrap();
    assert_eq!(code.device_id, borya_id);
    // Listing a device gives it its prekey.
    let _ = listed(&borya, &borya_id);
    let prekey = borya.current_kyber_spk_upload().unwrap().unwrap();
    let share = |s: Arc<LocalStore>, secret: Vec<u8>| {
        let target = HistoryTarget {
            device_id: code.device_id.clone(),
            account: vec![listed(&borya, &borya_id)],
            pins: Some(code.fingerprint.clone()),
            kyber_prekey_id: prekey.key_id,
            kyber_prekey_public: prekey.public_key.clone(),
            kyber_prekey_created_at: prekey.created_at,
            kyber_prekey_hybrid_signature: prekey.hybrid_signature.clone(),
        };
        let (_, user, id) = chat();
        let key = MEDIA_KEY.to_vec();
        anna.history_share_chat(s, user, id, true, target, secret, key, None, vec![])
    };
    assert!(matches!(
        share(into.clone(), code.secret.clone()),
        Err(HistoryExportError::NothingToShare)
    ));
    assert!(matches!(
        share(from.clone(), vec![0; 31]),
        Err(HistoryExportError::Protocol { .. })
    ));
    let export = share(from.clone(), code.secret.clone()).unwrap();

    let take = |code: String| {
        let (user, key) = (NEW.to_vec(), MEDIA_KEY.to_vec());
        borya
            .clone()
            .history_take_chat(into.clone(), user, ANNA_ID.into(), code, key, None, 9)
    };
    assert!(matches!(
        take("konstruct://take-chat?id=1".into()),
        Err(HistoryImportError::Protocol { .. })
    ));
    let import = take(text).unwrap();
    assert_eq!(import.offer(), None);

    let mut back = Vec::new();
    loop {
        let mut data = match export.next().unwrap() {
            HistoryExportStep::Write { data } => data,
            HistoryExportStep::AwaitReply => {
                assert_eq!(back.len(), history_reply_len() as usize);
                export.accept_reply(std::mem::take(&mut back)).unwrap();
                continue;
            }
            HistoryExportStep::AwaitConsent => {
                assert_eq!(back.len(), history_consent_len() as usize);
                export.accept_consent(std::mem::take(&mut back)).unwrap();
                continue;
            }
            HistoryExportStep::NeedMedia { media_id } => panic!("no file {media_id}"),
            HistoryExportStep::Done => break,
        };
        while !data.is_empty() {
            let rest = data.split_off(import.need().unwrap() as usize);
            match import.feed(std::mem::replace(&mut data, rest)).unwrap() {
                HistoryStatus::AwaitKeys { sender_device_id } => {
                    assert_eq!(sender_device_id, anna_id);
                    let account = vec![listed(&anna, &anna_id)];
                    back = import.accept_sender(account).unwrap().unwrap();
                }
                HistoryStatus::AwaitConsent => {
                    assert_eq!(
                        import.offer(),
                        Some(SharedChatOffer {
                            from_account: ANNA_ID.into(),
                            past_accounts: vec![PAST_ID.into()],
                            messages: 1,
                            media_bytes: 0,
                            first_message_ms: 1_000,
                            last_message_ms: 1_000,
                        })
                    );
                    back = import.consent().unwrap();
                }
                _ => {}
            }
        }
    }
    assert_eq!(import.end_of_input().unwrap().messages_added, 1);

    let held = into.message("hers".into()).unwrap().unwrap();
    assert_eq!(held.copied_from.as_deref(), Some(ANNA_ID));
    assert!(message_is_closed(held.past_account, held.copied_from));
    let copies = into.chat_copies("the-chat".into()).unwrap();
    assert_eq!(copies.len(), 1);
    assert_eq!((copies[0].messages, copies[0].first_at), (1, 1_000));
    let gone = into
        .remove_chat_copy("the-chat".into(), ANNA_ID.into())
        .unwrap();
    assert_eq!((gone.messages, gone.media.len()), (1, 0));
    assert!(into.message("hers".into()).unwrap().is_none());
}
