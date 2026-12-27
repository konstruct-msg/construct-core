use super::{history_peer, named_core};
use crate::history::{record_type, records};
use crate::{
    DeviceCertKeys, HistoryError, HistoryImport, HistoryImportError, HistoryPeerKeys, HistoryPin,
    HistoryRecordOut, HistoryStatus, LocalStore, OfferedPeerDevice, OrchestratorCore,
    history_qr_fingerprint,
};
use std::sync::Arc;

const ACCOUNT: [u8; 16] = [0x31; 16];
const PEER: [u8; 16] = [0x29; 16];
const MESSAGE: &str = "verified-file-message";

struct FileTransfer {
    receiver: Arc<OrchestratorCore>,
    sender_id: String,
    sender_keys: HistoryPeerKeys,
    file: Vec<u8>,
}

impl FileTransfer {
    fn new() -> Self {
        let (sender, sender_id) = named_core();
        let (receiver, _) = named_core();
        let sender_keys = history_peer(&sender);
        let offer = sender
            .history_offer_file(ACCOUNT.to_vec(), history_peer(&receiver))
            .unwrap();
        let mut manifest = vec![0x08, 1, 0x12, 16];
        manifest.extend(offer.snapshot_id());
        manifest.extend([0x1a, 16]);
        manifest.extend(ACCOUNT);
        manifest.extend([0x68, 1]); // transcript only
        let message = records::MessageRecord {
            id: MESSAGE.into(),
            from_user_id: PEER.to_vec(),
            to_user_id: ACCOUNT.to_vec(),
            timestamp_unix_ms: 10,
            body: Some(records::MessageBody::Content(records::text_content(
                "from CTHF",
            ))),
            ..Default::default()
        };
        let mut file = offer.first_frame();
        file.extend(
            offer
                .push_records(vec![
                    HistoryRecordOut {
                        record_type: record_type::MANIFEST,
                        proto: manifest,
                    },
                    HistoryRecordOut {
                        record_type: record_type::MESSAGE,
                        proto: message.encode(),
                    },
                ])
                .unwrap(),
        );
        file.extend(offer.finish().unwrap());
        Self {
            receiver,
            sender_id,
            sender_keys,
            file,
        }
    }

    fn pin(&self) -> Vec<u8> {
        history_qr_fingerprint(
            self.sender_keys.identity_public.clone(),
            self.sender_keys.hybrid_public.clone(),
        )
    }

    /// The directory's answer for the account: the sender, with the keys the checks here read.
    fn account(&self) -> Vec<OfferedPeerDevice> {
        vec![OfferedPeerDevice {
            device_id: self.sender_id.clone(),
            keys: DeviceCertKeys {
                identity_public: self.sender_keys.identity_public.clone(),
                verifying_key: Vec::new(),
                hybrid_public: self.sender_keys.hybrid_public.clone(),
                hybrid_binding: Vec::new(),
            },
            certificate: None,
        }]
    }

    fn start(
        &self,
        store: Arc<LocalStore>,
        pin: HistoryPin,
        media_key: Vec<u8>,
    ) -> Result<Arc<HistoryImport>, HistoryImportError> {
        self.receiver.clone().history_import(
            store,
            ACCOUNT.to_vec(),
            true,
            pin,
            media_key,
            None,
            100,
        )
    }

    fn open(&self, store: Arc<LocalStore>) -> Arc<HistoryImport> {
        let fingerprint = self.pin();
        self.start(store, HistoryPin::Fingerprint { fingerprint }, vec![9; 32])
            .unwrap()
    }

    fn header(&self, import: &HistoryImport) -> usize {
        let n = import.need().unwrap() as usize;
        let step = import.feed(self.file[..n].to_vec()).unwrap();
        assert!(
            matches!(step, HistoryStatus::AwaitKeys { sender_device_id } if sender_device_id == self.sender_id)
        );
        n
    }

    fn pump(&self, import: &HistoryImport, from: usize) {
        let mut remaining = &self.file[from..];
        while !remaining.is_empty() {
            let n = import.need().unwrap() as usize;
            assert_ne!(n, 0, "input after protocol EOF");
            let (block, tail) = remaining.split_at(remaining.len().min(n));
            remaining = tail;
            let status = import.feed(block.to_vec()).unwrap();
            assert!(matches!(
                status,
                HistoryStatus::NeedMore | HistoryStatus::Done
            ));
        }
    }
}

fn store() -> Arc<LocalStore> {
    Arc::new(LocalStore::in_memory(vec![0x42; 32]).unwrap())
}

#[test]
fn an_import_without_the_right_pin_writes_nothing() {
    let transfer = FileTransfer::new();
    let store = store();
    let mut wrong = transfer.pin();
    wrong[0] ^= 1;
    for (pin, why) in [
        (HistoryPin::Absent, HistoryError::QrPinAbsent),
        (
            HistoryPin::Fingerprint { fingerprint: wrong },
            HistoryError::QrPinMismatch,
        ),
    ] {
        let import = transfer.start(store.clone(), pin, vec![9; 32]).unwrap();
        transfer.header(&import);
        assert_eq!(
            import.accept_sender(transfer.account()),
            Err(HistoryImportError::Protocol { reason: why })
        );
        assert!(matches!(
            import.feed(vec![0]),
            Err(HistoryImportError::Stopped)
        ));
    }
    let import = transfer.open(store.clone());
    transfer.header(&import);
    assert_eq!(
        import.accept_sender(Vec::new()),
        Err(HistoryImportError::UnknownSender)
    );
    assert!(store.contacts().unwrap().is_empty());
    assert!(store.chats().unwrap().is_empty());
    assert!(store.message(MESSAGE.into()).unwrap().is_none());

    let short = HistoryPin::Fingerprint {
        fingerprint: vec![1; 31],
    };
    assert!(matches!(
        transfer.start(store.clone(), short, vec![9; 32]),
        Err(HistoryImportError::Protocol {
            reason: HistoryError::QrPinMismatch
        })
    ));
    assert!(matches!(
        transfer.start(store, HistoryPin::BundleOnly, vec![9; 31]),
        Err(HistoryImportError::Storage)
    ));
}

#[test]
fn a_second_import_keeps_the_held_row() {
    let transfer = FileTransfer::new();
    let store = store();
    let import = transfer.open(store.clone());
    let from = transfer.header(&import);
    import.accept_sender(transfer.account()).unwrap();
    transfer.pump(&import, from);
    assert_eq!(import.summary().sender_fingerprint, None);
    let summary = import.end_of_input().unwrap();
    assert_eq!((summary.messages_added, summary.messages_kept), (1, 0));
    assert_eq!(summary.sender_fingerprint, Some(transfer.pin()));
    let message = store
        .message(MESSAGE.into())
        .unwrap()
        .expect("committed message");
    let replay = transfer.open(store.clone());
    let from = transfer.header(&replay);
    replay.accept_sender(transfer.account()).unwrap();
    transfer.pump(&replay, from);
    let summary = replay.end_of_input().unwrap();
    assert_eq!((summary.messages_added, summary.messages_kept), (0, 1));
    let kept = store
        .message(MESSAGE.into())
        .unwrap()
        .expect("replayed message");
    assert_eq!(message.body, kept.body);
    assert_eq!(message.chat_id, kept.chat_id);
    assert_eq!(store.message_count().unwrap(), 1);
}

#[test]
fn an_import_ends_at_the_actual_end() {
    let transfer = FileTransfer::new();
    let store = store();
    let incomplete = transfer.open(store.clone());
    transfer.header(&incomplete);
    incomplete.accept_sender(transfer.account()).unwrap();
    assert_eq!(
        incomplete.end_of_input(),
        Err(HistoryImportError::Protocol {
            reason: HistoryError::Truncated
        })
    );
    let trailing = transfer.open(store.clone());
    let from = transfer.header(&trailing);
    trailing.accept_sender(transfer.account()).unwrap();
    transfer.pump(&trailing, from);
    assert!(matches!(
        trailing.feed(vec![0x01]),
        Err(HistoryImportError::Protocol {
            reason: HistoryError::Malformed
        })
    ));
    assert_eq!(trailing.end_of_input(), Err(HistoryImportError::Stopped));
    assert_eq!(trailing.summary().messages_added, 1);
    assert_eq!(store.message_count().unwrap(), 1);
}

#[test]
fn an_import_cannot_succeed_after_a_wipe() {
    let transfer = FileTransfer::new();
    let store = store();
    let import = transfer.open(store.clone());
    let from = transfer.header(&import);
    import.accept_sender(transfer.account()).unwrap();
    transfer.pump(&import, from);
    store.wipe().unwrap();
    assert_eq!(import.end_of_input(), Err(HistoryImportError::StoreClosed));
}
