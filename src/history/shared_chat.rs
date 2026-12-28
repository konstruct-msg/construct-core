//! The chat with a past account of a contact, on the phone that kept it: what of it can be handed to
//! their new account (`construct-docs/decisions/a-contact-hands-over-the-shared-chat.md`); and on
//! the other side, taking such a copy out again.

use std::collections::{HashMap, HashSet};

use construct_store::{Message, Store, StoreError};

use super::export::{ExportError, LeftOut, unsent};
use super::import::held_media;
use super::media_gate::is_media_id;
use super::media_place::MediaPlace;
use super::project::{self, MessageExport, Parties};
use super::records::{self, MediaRef};
use super::wire;

/// Messages read from the store at a time.
const PAGE: u32 = 200;

/// Which chat, and between whom. The past accounts are those of its messages.
#[derive(Debug, Clone, Default)]
pub struct SharedChat {
    pub(super) chat_id: String,
    /// The account the chat is with now, which it is handed to.
    pub(super) receiver: [u8; 16],
    pub(super) parties: Parties,
    pub(super) messages: u64,
    pub(super) first_ms: i64,
    pub(super) last_ms: i64,
    /// The files its messages name.
    pub(super) media: HashMap<String, MediaRef>,
}

/// What handing the chat over would send, for the person who decides about it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SharedChatSize {
    pub messages: u64,
    pub first_message_ms: i64,
    pub last_message_ms: i64,
    pub media: u64,
    pub media_bytes: u64,
}

/// # Errors
/// The store could not be read.
pub fn size(
    store: &Store,
    account_id: [u8; 16],
    chat_id: &str,
    place: &MediaPlace,
    elsewhere: &HashMap<String, u64>,
) -> Result<SharedChatSize, StoreError> {
    let mut chat = SharedChat::read(store, account_id, chat_id)?;
    let media = place.measure(store, std::mem::take(&mut chat.media), elsewhere);
    Ok(SharedChatSize {
        messages: chat.messages,
        first_message_ms: chat.first_ms,
        last_message_ms: chat.last_ms,
        media: media.found.len() as u64,
        media_bytes: media.bytes,
    })
}

impl SharedChat {
    /// What the chat `chat_id` of `account_id` can hand to the person it is with now.
    ///
    /// # Errors
    /// The store could not be read; or there is no such chat, or nothing in it to hand over.
    pub fn of(store: &Store, account_id: [u8; 16], chat_id: &str) -> Result<Self, ExportError> {
        let receiver = store
            .chat(chat_id)?
            .and_then(|chat| records::raw(&chat.peer_id)?.try_into().ok())
            .ok_or(ExportError::NothingToShare)?;
        let chat = Self::read(store, account_id, chat_id)?;
        if chat.messages == 0 {
            return Err(ExportError::NothingToShare);
        }
        Ok(Self { receiver, ..chat })
    }

    /// The whole chat, for what the first record says of it.
    fn read(store: &Store, account_id: [u8; 16], chat_id: &str) -> Result<Self, StoreError> {
        let mut chat = Self {
            chat_id: chat_id.to_owned(),
            parties: Parties {
                from_account: records::dashed(&account_id)
                    .expect("a 16-byte account has a dashed form"),
                past_accounts: Vec::new(),
            },
            ..Default::default()
        };
        let mut after = None;
        loop {
            let page = chat.page(store, after.as_ref())?;
            for m in &page {
                // One account at a time: a row may be with one we have not seen yet.
                let Some(past) = m.past_account.clone() else {
                    continue;
                };
                let parties = Parties {
                    past_accounts: vec![past.clone()],
                    ..chat.parties.clone()
                };
                let Ok((_, media)) = message(m, &parties) else {
                    continue;
                };
                for media in media.into_iter().filter(|m| is_media_id(&m.id)) {
                    chat.media.entry(media.id.clone()).or_insert(media);
                }
                if !chat.parties.past_accounts.contains(&past) {
                    chat.parties.past_accounts.push(past);
                }
                if chat.messages == 0 {
                    (chat.first_ms, chat.last_ms) = (m.timestamp, m.timestamp);
                }
                chat.messages += 1;
                chat.first_ms = chat.first_ms.min(m.timestamp);
                chat.last_ms = chat.last_ms.max(m.timestamp);
            }
            match next_place(&page) {
                Some(place) => after = Some(place),
                None => return Ok(chat),
            }
        }
    }

    /// The first record's word on it.
    pub(super) fn announced(&self) -> wire::SharedChat {
        let raw = |id: &String| records::raw(id).unwrap_or_default();
        wire::SharedChat {
            from_account: raw(&self.parties.from_account),
            past_accounts: self.parties.past_accounts.iter().map(raw).collect(),
            first_message_ms: self.first_ms,
            last_message_ms: self.last_ms,
        }
    }

    pub(super) fn page(
        &self,
        store: &Store,
        after: Option<&(String, String)>,
    ) -> Result<Vec<Message>, StoreError> {
        let place = after.map(|(key, id)| (key.as_str(), id.as_str()));
        store.past_messages_after(&self.chat_id, place, PAGE)
    }
}

pub(super) fn next_place(page: &[Message]) -> Option<(String, String)> {
    page.last()
        .filter(|_| page.len() == PAGE as usize)
        .map(|m| (m.order_key.clone(), m.id.clone()))
}

/// The message as its record and the files it names; what the other side would refuse is left out.
pub(super) fn message(m: &Message, parties: &Parties) -> Result<(Vec<u8>, Vec<MediaRef>), LeftOut> {
    let (record, media) = match project::export_shared_message(m, &parties.from_account) {
        MessageExport::Record { record, media } => (record, media),
        MessageExport::Control => return Err(LeftOut::Control),
        MessageExport::Empty | MessageExport::Legacy => return Err(LeftOut::Unreadable),
    };
    if unsent(m) {
        return Err(LeftOut::Unsent);
    }
    if project::import_shared_message(&record, parties).is_err() {
        return Err(LeftOut::Invalid);
    }
    Ok((record, media))
}

/// What is gone with a copy.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RemovedCopy {
    pub messages: u32,
    /// The files its messages named and no other message or note does. They are the platform's to
    /// delete.
    pub media: Vec<String>,
}

/// Takes everything `from_account` handed over out of the chat again.
///
/// # Errors
/// The store could not be read or written.
pub fn remove_copy(
    store: &Store,
    chat_id: &str,
    from_account: &str,
) -> Result<RemovedCopy, StoreError> {
    let mut named = HashSet::new();
    let mut after: Option<(String, String)> = None;
    loop {
        let place = after.as_ref().map(|(key, id)| (key.as_str(), id.as_str()));
        let page = store.copied_messages_after(chat_id, from_account, place, PAGE)?;
        let bodies = page.iter().filter_map(|m| project::body_of(&m.body));
        named.extend(
            bodies
                .flat_map(|body| records::media_refs(&body))
                .map(|r| r.id),
        );
        match next_place(&page) {
            Some(place) => after = Some(place),
            None => break,
        }
    }
    let messages = store.delete_copy(chat_id, from_account)?;
    for held in held_media(store)? {
        named.remove(&held);
    }
    for held in store.notes_media()? {
        named.remove(&held.media_id);
    }
    let mut media: Vec<_> = named.into_iter().filter(|id| is_media_id(id)).collect();
    media.sort_unstable();
    Ok(RemovedCopy { messages, media })
}
