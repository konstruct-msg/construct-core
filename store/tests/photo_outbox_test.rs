use construct_store::payload::{encode, kind};
use construct_store::{Chat, Contact, Message, Store, delivery};

const KEY: [u8; 32] = [41; 32];
const ID: &str = "2e8b1aa8-3df0-4379-9b43-ceefc3dae619";
const CHECKPOINT: &[u8] = b"opaque photo checkpoint";
const CIPHERTEXT: &[u8] = &[0, 0xff, 5, 0x80, 19];

fn photo_dir(dir: &tempfile::TempDir) -> std::path::PathBuf {
    dir.path().join("construct.db.photo-outbox")
}

fn photo_chat(store: &Store) -> Message {
    store
        .upsert_contact(&Contact {
            id: "peer".into(),
            ..Contact::default()
        })
        .unwrap();
    store
        .upsert_chat(&Chat {
            id: "chat".into(),
            peer_id: "peer".into(),
            ..Chat::default()
        })
        .unwrap();
    Message {
        id: ID.into(),
        chat_id: "chat".into(),
        from_user_id: "me".into(),
        to_user_id: "peer".into(),
        is_sent_by_me: true,
        order_key: "order-photo".into(),
        timestamp: 231,
        body: b"placeholder".to_vec(),
        delivery_status: delivery::SENDING,
        reply_to_message_id: Some("replied".into()),
        ..Message::default()
    }
}

fn ready_body() -> Vec<u8> {
    encode(kind::MESSAGE_CONTENT, b"wire message with an album")
}

#[test]
fn a_photo_recovers_both_sides_of_the_ack_under_the_same_message_id() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("construct.db");
    let store = Store::open(&path, &KEY).unwrap();
    let photo = photo_chat(&store);
    assert!(
        store
            .stage_photo_upload(&photo, CHECKPOINT, CIPHERTEXT)
            .unwrap()
    );
    assert!(
        !store
            .stage_photo_upload(&photo, b"other bytes", b"other blob")
            .unwrap()
    );
    drop(store);

    let store = Store::open(&path, &KEY).unwrap();
    assert_eq!(store.pending_photo_ids().unwrap(), [ID]);
    let read = store.load_photo_upload(ID).unwrap().unwrap();
    assert_eq!(read.checkpoint, CHECKPOINT);
    assert_eq!(read.ciphertext, CIPHERTEXT);
    assert_eq!(store.message(ID).unwrap(), Some(photo.clone()));
    assert!(
        store
            .own_messages_in_status(delivery::SENDING, 20)
            .unwrap()
            .is_empty()
    );
    assert!(store.set_delivery_status(ID, delivery::FAILED).unwrap());
    assert!(store.pending_sends(None, 3, 20).unwrap().is_empty());
    assert_eq!(
        store.load_photo_upload(ID).unwrap().unwrap().ciphertext,
        CIPHERTEXT
    );
    assert_eq!(store.collect_photo_files().unwrap(), 0);
    assert!(
        store
            .complete_photo_upload(ID, b"not an album", None)
            .is_err()
    );
    assert_eq!(
        store.load_photo_upload(ID).unwrap().unwrap().checkpoint,
        CHECKPOINT
    );
    assert!(
        store
            .complete_photo_upload(ID, &ready_body(), Some("purple sunrise"))
            .unwrap()
    );
    drop(store);

    let store = Store::open(&path, &KEY).unwrap();
    assert!(store.pending_photo_ids().unwrap().is_empty());
    assert!(store.load_photo_upload(ID).unwrap().is_none());
    assert_eq!(store.collect_photo_files().unwrap(), 0);
    assert_eq!(std::fs::read(photo_dir(&dir).join(ID)).unwrap(), CIPHERTEXT);
    assert!(
        !store
            .complete_photo_upload(ID, &encode(kind::MESSAGE_CONTENT, b"late response"), None)
            .unwrap()
    );
    let expected = Message {
        body: ready_body(),
        delivery_status: delivery::QUEUED,
        ..photo
    };
    assert_eq!(store.pending_sends(None, 3, 20).unwrap(), [expected]);
    assert_eq!(store.search("sunrise", 20).unwrap()[0].message_id, ID);
    assert_eq!(store.message_count().unwrap(), 1);
    assert!(store.set_delivery_status(ID, delivery::SENT).unwrap());
    assert_eq!(store.collect_photo_files().unwrap(), 1);
    assert!(!photo_dir(&dir).join(ID).exists());
}

#[test]
fn deleting_the_placeholder_or_chat_refuses_an_upload_ack_that_arrives_late() {
    for delete_chat in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("construct.db"), &KEY).unwrap();
        let photo = photo_chat(&store);
        assert!(
            store
                .stage_photo_upload(&photo, CHECKPOINT, CIPHERTEXT)
                .unwrap()
        );
        if delete_chat {
            store.delete_chat(&photo.chat_id).unwrap();
        } else {
            store.delete_message(ID).unwrap();
        }
        assert!(store.pending_photo_ids().unwrap().is_empty());
        assert_eq!(store.collect_photo_files().unwrap(), 1);
        assert!(!photo_dir(&dir).join(ID).exists());
        assert!(
            !store
                .complete_photo_upload(ID, &ready_body(), None)
                .unwrap()
        );
        assert!(store.message(ID).unwrap().is_none());
        if delete_chat {
            assert!(
                !store
                    .stage_photo_upload(&photo, CHECKPOINT, CIPHERTEXT)
                    .unwrap()
            );
        }
    }
}

#[test]
fn blocking_drops_unfinished_photos_and_unblocking_does_not_restore_them() {
    for ack_recorded in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("construct.db"), &KEY).unwrap();
        let photo = photo_chat(&store);
        assert!(
            store
                .stage_photo_upload(&photo, CHECKPOINT, CIPHERTEXT)
                .unwrap()
        );
        if ack_recorded {
            assert!(
                store
                    .complete_photo_upload(ID, &ready_body(), None)
                    .unwrap()
            );
        }
        assert!(store.set_contact_blocked("peer", true).unwrap());
        assert_eq!(store.collect_photo_files().unwrap(), 1);
        assert!(!photo_dir(&dir).join(ID).exists());
        assert!(store.message(ID).unwrap().is_none());
        assert!(
            !store
                .stage_photo_upload(&photo, CHECKPOINT, CIPHERTEXT)
                .unwrap()
        );
        assert!(store.set_contact_blocked("peer", false).unwrap());
        assert!(store.pending_photo_ids().unwrap().is_empty());
        assert!(store.pending_sends(None, 3, 20).unwrap().is_empty());
    }
}

#[test]
fn failed_publication_does_not_leave_a_job_or_placeholder() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().join("construct.db"), &KEY).unwrap();
    let photo = photo_chat(&store);
    std::fs::write(photo_dir(&dir), b"not a directory").unwrap();
    assert!(
        store
            .stage_photo_upload(&photo, CHECKPOINT, CIPHERTEXT)
            .is_err()
    );
    assert!(store.pending_photo_ids().unwrap().is_empty());
    assert!(store.message(ID).unwrap().is_none());
}

#[test]
fn crash_orphans_are_collected_and_wiping_removes_the_live_ciphertext() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("construct.db");
    let store = Store::open(&path, &KEY).unwrap();
    let photo = photo_chat(&store);
    let blobs = photo_dir(&dir);
    std::fs::create_dir(&blobs).unwrap();
    std::fs::write(blobs.join(ID), CIPHERTEXT).unwrap();
    std::fs::write(blobs.join(format!("{ID}.part")), CIPHERTEXT).unwrap();
    assert_eq!(store.collect_photo_files().unwrap(), 2);
    assert!(
        store
            .stage_photo_upload(&photo, CHECKPOINT, CIPHERTEXT)
            .unwrap()
    );
    assert!(blobs.join(ID).exists());
    store.wipe().unwrap();
    assert!(!blobs.exists());
    assert!(!path.exists());
}

/// The chat goes on with another account while a photo to the old one is being uploaded: the
/// upload is not started again, and one the server had already taken is not queued for the new
/// account. Undone, it is the old account's to send again.
///
/// Mutation: queue it whatever the account — the photo waits in a chat that sends it nowhere.
#[test]
fn a_photo_to_a_past_account_is_not_sent_on() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().join("construct.db"), &KEY).unwrap();
    let photo = photo_chat(&store);
    store
        .upsert_contact(&Contact {
            id: "new".into(),
            ..Contact::default()
        })
        .unwrap();
    store
        .stage_photo_upload(&photo, CHECKPOINT, CIPHERTEXT)
        .unwrap();

    store.continue_chat("chat", "new", 1).unwrap();
    assert!(store.pending_photo_ids().unwrap().is_empty());
    assert!(
        store
            .complete_photo_upload(ID, &ready_body(), None)
            .unwrap()
    );
    let status = |id: &str| store.message(id).unwrap().unwrap().delivery_status;
    assert_eq!(status(ID), delivery::FAILED);
    assert!(store.pending_sends(None, 5, 10).unwrap().is_empty());

    store
        .undo_chat_continuation("chat", "peer")
        .unwrap()
        .unwrap();
    assert_eq!(store.pending_sends(None, 5, 10).unwrap()[0].id, ID);
}
