//! One history transfer out of the open store: to a device over the local network, or into a file
//! for it, transcript and media. The platform writes the bytes and fetches our account's devices;
//! what is sent, in what order and to whom is decided here, once for every client
//! (`construct-docs/decisions/one-history-stream-three-keys.md`).
//!
//! A row the other device's import would refuse is left out and counted: one refused record ends
//! the whole transfer there.

use std::collections::{HashMap, HashSet, VecDeque};

use construct_store::sealed_file::{SealError, is_media_id};
use construct_store::{Message, Store, StoreError, delivery};

use crate::crypto::device_certificate::OfferedDevice;
use crate::crypto::kyber_prekey_auth::{KyberPrekeySignature, check_kyber_prekey_hybrid_signature};
use crate::protobuf_wire::FieldWriter;

use super::frames;
use super::media_place::{ClearMedia, MediaPlace};
use super::pins::Pins;
use super::project::{self, MessageExport};
use super::records::MediaRef;
use super::session::{DeviceKeys, PeerKeys, Sender, Source};
use super::{HistoryFailure, MAX_BLOB_BYTES, phase, record_type, records, trust};

/// Messages read from the store at a time.
const PAGE: u32 = 200;

/// A failure stops this export: the other end sees a stream cut short. A retry starts a new one.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ExportError {
    #[error(transparent)]
    History(#[from] HistoryFailure),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Media(#[from] SealError),
    /// Our account lists no device with the id asked for.
    #[error("the receiving device is not in the account")]
    UnknownReceiver,
    #[error("the history export has stopped")]
    Stopped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Contents {
    /// Contacts, chats, calls, messages and reactions.
    Transcript,
    /// The files alone, for the messages an earlier transfer brought.
    Media,
    /// The transcript, then the files.
    All,
    /// Nothing: a signed answer that this device sends no history. Over the network only.
    Skip,
}

impl Contents {
    fn transcript(self) -> bool {
        matches!(self, Self::Transcript | Self::All)
    }

    fn media(self) -> bool {
        matches!(self, Self::Media | Self::All)
    }

    fn phase(self) -> u64 {
        match self {
            Self::Media => phase::MEDIA,
            Self::All => phase::ALL,
            Self::Transcript | Self::Skip => phase::TRANSCRIPT,
        }
    }
}

/// The receiving device's Kyber signed prekey, as its bundle presents it.
#[derive(Debug, Clone, Copy)]
pub struct Prekey<'a> {
    pub id: u32,
    pub public: &'a [u8],
    pub created_at: u64,
    pub hybrid_signature: &'a [u8],
}

/// The device the history is for.
#[derive(Debug, Clone)]
pub struct Target<'a> {
    pub device_id: &'a str,
    /// Every device the directory lists for our account: the one that vouches for the target is
    /// among them.
    pub account: &'a [OfferedDevice<'a>],
    /// The devices of the account this one was shown.
    pub held: Pins,
    pub prekey: Prekey<'a>,
}

impl Target<'_> {
    /// The keys to seal the stream for, once they are known to be the device's own. The transcript
    /// is the whole account's: the directory's word alone does not open it. A skip gives nothing
    /// away, so it is not held to that.
    fn keys(&self, keys: &dyn DeviceKeys, contents: Contents) -> Result<PeerKeys, ExportError> {
        let (known, pin) = trust::believe(keys, self.device_id, self.account, &self.held)?
            .ok_or(ExportError::UnknownReceiver)?;
        if known.hybrid_public.is_empty() || self.prekey.public.is_empty() {
            return Err(HistoryFailure::NoHybridKey.into());
        }
        if contents != Contents::Skip {
            if pin == Pins::DirectoryOnly {
                return Err(HistoryFailure::QrPinAbsent.into());
            }
            frames::check_pins(&known.identity_public, &known.hybrid_public, &pin)?;
            let signed = check_kyber_prekey_hybrid_signature(
                &known.hybrid_public,
                self.prekey.public,
                self.prekey.created_at,
                Some(self.prekey.hybrid_signature),
            );
            if signed != KyberPrekeySignature::Valid {
                return Err(HistoryFailure::SignatureInvalid.into());
            }
        }
        Ok(PeerKeys {
            identity_public: known
                .identity_public
                .try_into()
                .map_err(|_| HistoryFailure::Malformed)?,
            hybrid_public: known.hybrid_public,
            kyber_prekey_public: self.prekey.public.to_vec(),
            kyber_prekey_id: self.prekey.id,
        })
    }
}

/// What is written so far, and what the other device will not get.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ExportSummary {
    pub messages: u64,
    pub reactions: u64,
    pub calls: u64,
    pub media: u64,
    /// Our own messages nobody has received yet. The other device would show them as sent; this
    /// one sends them, and their copy comes with that.
    pub messages_unsent: u64,
    /// Messages this device never read, and rows from before CTM1.
    pub messages_unreadable: u64,
    /// Rows with an account or a value no import takes.
    pub rows_invalid: u64,
    /// Files a message names that this device does not hold, or cannot open.
    pub media_missing: u64,
    /// Files over what one record carries.
    pub media_too_large: u64,
    /// For the progress bar. The total is slightly over where the exact size is not known ahead.
    pub media_bytes_total: u64,
    pub media_bytes_sent: u64,
}

/// What to do next.
#[derive(Debug, PartialEq, Eq)]
pub enum Next {
    /// Write these bytes, possibly none, and ask again.
    Write(Vec<u8>),
    /// Read `frames::REPLY_LEN` bytes from the other device and call `accept_reply`.
    AwaitReply,
    /// Call `supply_media` with this file, one of those the platform said it keeps itself.
    NeedMedia { media_id: String },
    /// Everything is written.
    Done,
}

/// A place in the messages, as the store orders them: `None` before the first.
type Place = Option<(String, String)>;

enum Stage {
    FirstFrame,
    Reply,
    /// Reading every message for the files it names: their size goes into the first record.
    Plan(Place, HashMap<String, MediaRef>),
    Opening,
    Messages(Place),
    Reactions,
    NextMedia,
    Asked(MediaRef),
    /// Found, not announced yet.
    Found(MediaRef, ClearMedia, u64),
    Sending(ClearMedia),
    Finished,
    /// A step failed, or is being taken.
    Stopped,
}

/// Why a message does not travel.
enum LeftOut {
    /// Not a message to a person: nothing is missing without it.
    Control,
    Unsent,
    Unreadable,
    Invalid,
}

/// One outgoing transfer.
#[must_use]
pub struct Export {
    sender: Sender,
    source: Source,
    contents: Contents,
    own_account_id: String,
    place: MediaPlace,
    /// Files only the platform can read, by media id, with their size.
    elsewhere: HashMap<String, u64>,
    stage: Stage,
    /// Each chat's peer, by chat id.
    peers: HashMap<String, String>,
    /// The messages written: a reaction to any other would find nothing there.
    written: HashSet<String>,
    media: VecDeque<MediaRef>,
    summary: ExportSummary,
}

impl Export {
    /// `elsewhere` names the files that are in neither of `place`'s two places and that the
    /// platform can read on request (`Next::NeedMedia`), with their size.
    ///
    /// # Errors
    /// The account does not list the target, nothing vouches for its keys, or this device lacks a
    /// key of its own.
    pub fn new(
        keys: &dyn DeviceKeys,
        source: Source,
        account_id: [u8; 16],
        contents: Contents,
        target: &Target<'_>,
        place: MediaPlace,
        elsewhere: HashMap<String, u64>,
    ) -> Result<Self, ExportError> {
        let peer = target.keys(keys, contents)?;
        let skip = contents == Contents::Skip;
        let sender = match source {
            // The reply is held to `peer`, the very keys just believed.
            Source::Nearby => Sender::nearby(keys, account_id, &peer, skip, None)?,
            // Nobody waits for a file.
            Source::File if skip => return Err(HistoryFailure::Malformed.into()),
            Source::File => Sender::file(keys, account_id, &peer)?,
        };
        Ok(Self {
            sender,
            source,
            contents,
            own_account_id: records::dashed(&account_id)
                .expect("a 16-byte account has a dashed form"),
            place,
            elsewhere,
            stage: Stage::FirstFrame,
            peers: HashMap::new(),
            written: HashSet::new(),
            media: VecDeque::new(),
            summary: ExportSummary::default(),
        })
    }

    /// The next step: at most one page of messages or one piece of a file is read for it.
    ///
    /// # Errors
    /// The store or a file could not be read, or the export already stopped.
    pub fn next(&mut self, store: &Store) -> Result<Next, ExportError> {
        let mut out = Vec::new();
        self.stage = match std::mem::replace(&mut self.stage, Stage::Stopped) {
            Stage::Stopped => return Err(ExportError::Stopped),
            Stage::Finished => {
                self.stage = Stage::Finished;
                return Ok(Next::Done);
            }
            Stage::Reply => {
                self.stage = Stage::Reply;
                return Ok(Next::AwaitReply);
            }
            Stage::Asked(media) => {
                let media_id = media.id.clone();
                self.stage = Stage::Asked(media);
                return Ok(Next::NeedMedia { media_id });
            }
            Stage::FirstFrame => {
                out.extend_from_slice(self.sender.first_frame());
                match self.source {
                    _ if self.contents == Contents::Skip => Stage::Finished,
                    Source::Nearby => Stage::Reply,
                    Source::File => self.first_read(),
                }
            }
            Stage::Plan(after, found) => self.plan(store, after, found)?,
            Stage::Opening => self.write_opening(store, &mut out)?,
            Stage::Messages(after) => self.write_messages(store, after, &mut out)?,
            Stage::Reactions => {
                self.write_reactions(store, &mut out)?;
                Stage::NextMedia
            }
            Stage::NextMedia => match self.media.pop_front() {
                Some(media) => self.find(store, media),
                None => {
                    self.sender.finish(&mut out)?;
                    Stage::Finished
                }
            },
            Stage::Found(media, clear, len) => {
                self.sender
                    .begin_media(&media.id, &media.mime, len, &mut out)?;
                Stage::Sending(clear)
            }
            Stage::Sending(mut clear) => match clear.next_piece()? {
                Some(piece) => {
                    self.sender.push_media(&piece, &mut out)?;
                    self.summary.media_bytes_sent += piece.len() as u64;
                    Stage::Sending(clear)
                }
                None => {
                    self.summary.media += 1;
                    Stage::NextMedia
                }
            },
        };
        Ok(Next::Write(out))
    }

    /// The other device's reply, `frames::REPLY_LEN` bytes, after `Next::AwaitReply`.
    ///
    /// # Errors
    /// No reply was awaited; or it does not verify under the keys believed, and the export stops.
    pub fn accept_reply(&mut self, reply: &[u8]) -> Result<(), ExportError> {
        if !matches!(self.stage, Stage::Reply) {
            return Err(HistoryFailure::Malformed.into());
        }
        self.stage = Stage::Stopped;
        self.sender.accept_reply(reply)?;
        self.stage = self.first_read();
        Ok(())
    }

    /// The file `Next::NeedMedia` named, in the clear; `None` when it is gone.
    ///
    /// # Errors
    /// No file was asked for.
    pub fn supply_media(&mut self, bytes: Option<Vec<u8>>) -> Result<(), ExportError> {
        match std::mem::replace(&mut self.stage, Stage::NextMedia) {
            Stage::Asked(media) => {
                match bytes {
                    Some(bytes) => {
                        let len = bytes.len() as u64;
                        self.stage = Stage::Found(media, ClearMedia::whole(bytes), len);
                    }
                    None => self.summary.media_missing += 1,
                }
                Ok(())
            }
            other => {
                self.stage = other;
                Err(HistoryFailure::Malformed.into())
            }
        }
    }

    pub fn summary(&self) -> &ExportSummary {
        &self.summary
    }

    fn first_read(&self) -> Stage {
        if self.contents.media() {
            Stage::Plan(None, HashMap::new())
        } else {
            Stage::Opening
        }
    }

    // ── What travels ─────────────────────────────────────────────────────────

    /// A message as its record and the files it names.
    fn message(&self, m: &Message) -> Result<(Vec<u8>, Vec<MediaRef>), LeftOut> {
        let peer = self.peers.get(&m.chat_id).map(String::as_str);
        let (record, media) = match project::export_message(m, &self.own_account_id, peer) {
            MessageExport::Record { record, media } => (record, media),
            MessageExport::Control => return Err(LeftOut::Control),
            MessageExport::Empty | MessageExport::Legacy => return Err(LeftOut::Unreadable),
        };
        if m.is_sent_by_me && delivery::evidence_rank(m.delivery_status) == 0 {
            return Err(LeftOut::Unsent);
        }
        if !self.importable(record_type::MESSAGE, &record) {
            return Err(LeftOut::Invalid);
        }
        Ok((record, media))
    }

    /// Whether the other device's import takes the record: asked of that same import.
    fn importable(&self, kind: u8, record: &[u8]) -> bool {
        match kind {
            record_type::CONTACT => project::import_contact(record, None, 0).is_ok(),
            record_type::CHAT => project::import_chat(record).is_ok(),
            record_type::CALL => project::import_call(record, "", 0).is_ok(),
            record_type::REACTION => project::import_reaction(record, 0).is_ok(),
            _ => project::import_message(record, &self.own_account_id).is_ok(),
        }
    }

    // ── The transcript ───────────────────────────────────────────────────────

    /// The first record, then whom the messages are with: contacts, chats and calls.
    fn write_opening(&mut self, store: &Store, out: &mut Vec<u8>) -> Result<Stage, ExportError> {
        let mut manifest = FieldWriter::default();
        manifest.varint(1, 1);
        manifest.bytes(2, &self.sender.snapshot_id());
        manifest.bytes(3, &self.sender.user_id());
        manifest.varint(12, self.summary.media_bytes_total);
        manifest.varint(13, self.contents.phase());
        self.sender
            .push_record(record_type::MANIFEST, &manifest.out, out)?;
        if !self.contents.transcript() {
            return Ok(Stage::NextMedia);
        }
        for contact in store.every_contact(Some(&self.own_account_id))? {
            let record = project::export_contact(&contact);
            self.write_row(record_type::CONTACT, &record, out)?;
        }
        for chat in self.read_chats(store)? {
            let record = project::export_chat(&chat.peer_id, chat.is_pinned);
            self.write_row(record_type::CHAT, &record, out)?;
        }
        for call in store.calls(u32::MAX)? {
            let record = project::export_call(&call);
            if self.write_row(record_type::CALL, &record, out)? {
                self.summary.calls += 1;
            }
        }
        Ok(Stage::Messages(None))
    }

    /// `false`: the row is one no import takes, and is counted.
    fn write_row(
        &mut self,
        kind: u8,
        record: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<bool, ExportError> {
        if !self.importable(kind, record) {
            self.summary.rows_invalid += 1;
            return Ok(false);
        }
        self.sender.push_record(kind, record, out)?;
        Ok(true)
    }

    fn read_chats(&mut self, store: &Store) -> Result<Vec<construct_store::Chat>, StoreError> {
        let chats = store.chats()?;
        self.peers = chats
            .iter()
            .map(|c| (c.id.clone(), c.peer_id.clone()))
            .collect();
        Ok(chats)
    }

    fn write_messages(
        &mut self,
        store: &Store,
        after: Place,
        out: &mut Vec<u8>,
    ) -> Result<Stage, ExportError> {
        let (page, next) = read_page(store, after)?;
        for m in &page {
            match self.message(m) {
                Ok((record, _)) => {
                    self.sender
                        .push_record(record_type::MESSAGE, &record, out)?;
                    self.summary.messages += 1;
                    self.written.insert(m.id.to_lowercase());
                }
                Err(LeftOut::Control) => {}
                Err(LeftOut::Unsent) => self.summary.messages_unsent += 1,
                Err(LeftOut::Unreadable) => self.summary.messages_unreadable += 1,
                Err(LeftOut::Invalid) => self.summary.rows_invalid += 1,
            }
        }
        Ok(match next {
            Some(next) => Stage::Messages(Some(next)),
            None => Stage::Reactions,
        })
    }

    fn write_reactions(&mut self, store: &Store, out: &mut Vec<u8>) -> Result<(), ExportError> {
        let written = std::mem::take(&mut self.written);
        for reaction in store.all_reactions()? {
            if written.contains(&reaction.target_message_id.to_lowercase())
                && self.write_row(
                    record_type::REACTION,
                    &project::export_reaction(&reaction),
                    out,
                )?
            {
                self.summary.reactions += 1;
            }
        }
        Ok(())
    }

    // ── The media ────────────────────────────────────────────────────────────

    fn plan(
        &mut self,
        store: &Store,
        after: Place,
        mut found: HashMap<String, MediaRef>,
    ) -> Result<Stage, ExportError> {
        if after.is_none() {
            self.read_chats(store)?;
        }
        let (page, next) = read_page(store, after)?;
        for (_, media) in page.iter().filter_map(|m| self.message(m).ok()) {
            for media in media.into_iter().filter(|m| is_media_id(&m.id)) {
                found.entry(media.id.clone()).or_insert(media);
            }
        }
        if let Some(next) = next {
            return Ok(Stage::Plan(Some(next), found));
        }
        let mut sized = Vec::with_capacity(found.len());
        for media in found.into_values() {
            let size = self
                .place
                .size(store, &media.id)
                .or_else(|| self.elsewhere.get(&media.id).copied());
            match size {
                Some(size) if size > MAX_BLOB_BYTES => self.summary.media_too_large += 1,
                Some(size) => {
                    self.summary.media_bytes_total += size;
                    sized.push((size, media));
                }
                None => self.summary.media_missing += 1,
            }
        }
        // Small first: the photos are there long before the videos.
        sized.sort_by(|(a, m), (b, n)| (a, &m.id).cmp(&(b, &n.id)));
        self.media = sized.into_iter().map(|(_, media)| media).collect();
        Ok(Stage::Opening)
    }

    fn find(&mut self, store: &Store, media: MediaRef) -> Stage {
        if let Some((clear, len)) = self.place.open(store, &media) {
            Stage::Found(media, clear, len)
        } else if self.elsewhere.contains_key(&media.id) {
            Stage::Asked(media)
        } else {
            self.summary.media_missing += 1;
            Stage::NextMedia
        }
    }
}

/// One page of messages, and the place to read on from; `None` after the last page.
fn read_page(store: &Store, after: Place) -> Result<(Vec<Message>, Place), StoreError> {
    let place = after.as_ref().map(|(key, id)| (key.as_str(), id.as_str()));
    let page = store.all_messages_after(place, PAGE)?;
    let next = page
        .last()
        .filter(|_| page.len() == PAGE as usize)
        .map(|m| (m.order_key.clone(), m.id.clone()));
    Ok((page, next))
}
