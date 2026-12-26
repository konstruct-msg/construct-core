//! An opened message is stored before its key is spent (todo 428,
//! `decisions/opened-message-is-stored-before-its-key-is-spent.md`).
//!
//! The orchestrator does no I/O: it says what must be written first (`Action::KeepOpened`,
//! `MarkProcessed`) and what may leave after. This layer, under the orchestrator's own lock, does the
//! writing in `construct-store`, and only then hands out the rest — the session with the key spent
//! among it. What could not be written stays here and is tried again before anything else is done;
//! until it is written nothing that carries the spent key leaves: no event, no send, no export.
//!
//! The record of processed messages is here too, so a recorded one is answered here and never
//! reaches the orchestrator.

use crate::orchestration::orchestrator::decrypted_actions;
use crate::orchestration::{Action, EnvelopeFacts, IncomingEvent, Orchestrator, SecureStoreSlot};
use construct_store::{OpenedAgain, OpenedMessage, Store};
use std::collections::HashMap;
use std::sync::Arc;

/// The Rust client owns its store directly. Mobile bindings hold a wipeable handle.
pub(crate) enum InboxStore {
    Native(Arc<Store>),
    #[cfg(any(feature = "ios", feature = "mac", feature = "android"))]
    Platform(Arc<crate::LocalStore>),
}

impl InboxStore {
    fn with<T>(
        &self,
        f: impl FnOnce(&Store) -> Result<T, construct_store::StoreError>,
    ) -> Result<T, String> {
        match self {
            Self::Native(store) => f(store).map_err(|e| e.to_string()),
            #[cfg(any(feature = "ios", feature = "mac", feature = "android"))]
            Self::Platform(store) => store.with(f).map_err(|e| e.to_string()),
        }
    }
}

#[cfg(test)]
thread_local! {
    /// A store that takes no write, for the tests of this thread.
    pub(crate) static DISK_IS_FULL: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

/// One answer of the orchestrator: what is written first, and what leaves after.
#[derive(Default)]
struct Answer {
    opened: Vec<OpenedMessage>,
    processed: Vec<String>,
    forget_before: Option<i64>,
    then: Vec<Action>,
}

impl Answer {
    fn of(actions: Vec<Action>) -> Self {
        let mut answer = Self::default();
        for action in actions {
            match action {
                Action::KeepOpened {
                    contact_id,
                    message_id,
                    frame,
                    envelope,
                } => answer.opened.push(OpenedMessage {
                    message_id,
                    contact_id,
                    frame: frame.into_vec(),
                    account_id: envelope.account_id,
                    sent_at: envelope.sent_at,
                    order_key: envelope.order_key,
                    own_copy: envelope.own_copy,
                }),
                Action::MarkProcessed { message_id } => answer.processed.push(message_id),
                Action::ForgetProcessed { cutoff_secs } => {
                    answer.forget_before = Some((cutoff_secs as i64).saturating_mul(1000));
                }
                Action::MalformedDropped { ref message_id } => {
                    answer.processed.push(message_id.clone());
                    answer.then.push(action);
                }
                other => answer.then.push(other),
            }
        }
        answer
    }

    fn write(&self, store: &InboxStore) -> Result<(), String> {
        #[cfg(test)]
        if DISK_IS_FULL.get() {
            return Err("full".to_string());
        }
        if !self.opened.is_empty() || !self.processed.is_empty() {
            let now = crate::orchestration::system_clock().now_ms() as i64;
            store.with(|s| s.keep_opened(&self.opened, &self.processed, now))?;
        }
        if let Some(cutoff) = self.forget_before {
            store.with(|s| s.forget_processed_before(cutoff))?;
        }
        Ok(())
    }
}

/// The store and what waits for it. Never locked before the orchestrator when both are.
#[derive(Default)]
pub struct Opened {
    /// `None` until `keep_opened_in`: no message is opened before it.
    store: Option<Arc<InboxStore>>,
    unwritten: Option<Answer>,
    /// Written, not handed out yet: an answer the platform got an error for.
    written: Vec<Action>,
}

impl Opened {
    pub(crate) fn kept_in(store: Arc<InboxStore>) -> Self {
        Self {
            store: Some(store),
            ..Self::default()
        }
    }

    /// The store, for what must not go on without one: a message opened and kept nowhere is lost
    /// with the process, and nothing would say so.
    fn store(&self) -> Result<&Arc<InboxStore>, String> {
        self.store
            .as_ref()
            .ok_or_else(|| "none was given (keep_opened_in)".to_string())
    }

    /// Whether `event` brings a message processed before. A store that cannot say leaves the
    /// message unopened: a "no" would open it, a "yes" would drop it.
    fn processed_before(&self, event: &IncomingEvent) -> Result<Option<String>, String> {
        let IncomingEvent::MessageReceived { message_id, .. } = event else {
            return Ok(None);
        };
        let processed = self.store()?.with(|s| s.is_processed(message_id))?;
        Ok(processed.then(|| message_id.clone()))
    }

    pub fn handled(&self, message_id: &str) -> Result<(), String> {
        let Some(store) = &self.store else {
            return Ok(());
        };
        let opened = store.with(|s| s.opened_message(message_id))?;
        let split = opened.and_then(|message| split_message_id(&message.frame));
        store.with(|s| s.opened_handled(message_id, split.as_deref()))?;
        Ok(())
    }

    /// Write what an earlier answer could not. Called before anything that would spend another key
    /// or give out the session.
    pub fn settle(&mut self) -> Result<(), String> {
        if let (Some(store), Some(answer)) = (&self.store, self.unwritten.take()) {
            if let Err(e) = answer.write(store) {
                self.unwritten = Some(answer);
                return Err(e);
            }
            self.written.extend(answer.then);
        }
        Ok(())
    }

    /// `actions`, with what they need written. An error hands out nothing: the platform leaves the
    /// message to its redelivery, and the answer comes late, with the next event that `late` says
    /// may carry one.
    pub(crate) fn answer(
        &mut self,
        orch: &mut Orchestrator,
        actions: Vec<Action>,
        late: Late,
    ) -> Result<Vec<Action>, String> {
        let Some(store) = self.store.clone() else {
            return Ok(actions);
        };
        // `settled` came before: what `written` holds here is late, what `settle` adds is ours.
        let ours = self.written.len();
        self.unwritten = Some(Answer::of(actions));
        self.settle()?;
        // Opened before and not handled: handed out again, not dropped. Asked while `written` still
        // holds the answer, so an error here loses none of it.
        let mut unhandled = HashMap::new();
        for action in &self.written {
            if let Action::DuplicateDropped { message_id, .. } = action
                && let Some(message) = store.with(|s| s.opened_message(message_id))?
            {
                unhandled.insert(message_id.clone(), message);
            }
        }
        let ours = self.written.split_off(ours);
        let before = match late {
            Late::Bring => std::mem::take(&mut self.written),
            Late::Keep => Vec::new(),
        };
        let mut out: Vec<Action> = Vec::with_capacity(before.len() + ours.len());
        let before = before.into_iter().filter_map(|a| as_it_is_now(orch, a));
        for action in before.chain(ours) {
            let again = match &action {
                Action::DuplicateDropped { message_id, .. } => unhandled.remove(message_id),
                _ => None,
            };
            match again {
                Some(message) if hands_out(&out, &message.message_id) => {}
                Some(message) => out.extend(read_again(&store, message)),
                None => out.push(action),
            }
        }
        Ok(out)
    }

    /// What an earlier launch opened and nobody handled, for the event that says the app launched.
    fn unhandled_at(&self, event: &IncomingEvent) -> Result<OpenedAgain, String> {
        match (event, &self.store) {
            (IncomingEvent::AppLaunched, Some(store)) => Ok(store.with(|s| s.opened_again())?),
            _ => Ok(OpenedAgain::default()),
        }
    }

    /// `again` beside the answer to the `launch` that asked: a message that answer hands out
    /// already is not handed out twice.
    fn hand_out_again(&self, again: OpenedAgain, launch: &mut Vec<Action>) {
        let Some(store) = &self.store else { return };
        for message in again.messages {
            if !hands_out(launch, &message.message_id) {
                launch.extend(read_again(store, message));
            }
        }
        launch.extend(again.given_up.into_iter().map(|id| Action::NotifyError {
            code: "OPENED_NOT_HANDLED".to_string(),
            message: format!("message {id} was handed out on every launch allowed and not handled"),
        }));
    }
}

/// Whether an answer may carry an earlier one that had to wait for the store.
#[derive(Clone, Copy)]
pub(crate) enum Late {
    Bring,
    /// A send, or another call whose caller reads its own answer only. What is late waits on.
    Keep,
}

impl Late {
    fn with(event: &IncomingEvent) -> Self {
        match event {
            IncomingEvent::OutgoingMessage { .. }
            | IncomingEvent::OutgoingCallSignal { .. }
            | IncomingEvent::SessionNeeded { .. } => Self::Keep,
            _ => Self::Bring,
        }
    }
}

/// A late `action` as it is right now. The sessions moved on while it waited, and the platform has
/// saved newer ones: the bytes it was made with would bring an older session back, and the next
/// message would go under a number already used. `None` for a session that is gone by now.
fn as_it_is_now(orch: &Orchestrator, action: Action) -> Option<Action> {
    let Action::SaveToSecureStore { slot, data } = action else {
        return Some(action);
    };
    let now = match &slot {
        SecureStoreSlot::Session { contact_id } => orch.export_session_cfe(contact_id),
        SecureStoreSlot::OrchestratorState => orch.export_orchestrator_state_cfe(),
    };
    match now {
        Ok(bytes) => Some(Action::SaveToSecureStore {
            slot,
            data: bytes.into(),
        }),
        // Empty bytes are a deletion, which still stands.
        Err(_) => data
            .is_empty()
            .then_some(Action::SaveToSecureStore { slot, data }),
    }
}

/// The id of the message `frame` is a part of; `None` for one sent whole.
fn split_message_id(frame: &[u8]) -> Option<String> {
    let frame = crate::knst::Frame::parse(frame).ok()?;
    (frame.total_chunks > 1).then(|| crate::knst::message_id_string(&frame.message_id))
}

/// A kept message as the live path reads it. One this build finds no frame in is let go: no later
/// launch would read it either.
fn read_again(store: &InboxStore, message: OpenedMessage) -> Vec<Action> {
    let id = message.message_id.clone();
    let actions = decrypted_actions(
        message.contact_id,
        message.message_id,
        message.frame,
        EnvelopeFacts {
            account_id: message.account_id,
            sent_at: message.sent_at,
            order_key: message.order_key,
            own_copy: message.own_copy,
        },
    );
    if !hands_out(&actions, &id) {
        let _ = store.with(|s| s.opened_handled(&id, None));
    }
    actions
}

/// Whether `actions` hand out what the kept message `id` says.
fn hands_out(actions: &[Action], id: &str) -> bool {
    actions.iter().any(|action| match action {
        Action::MessageDecrypted { message_id, .. }
        | Action::ControlFrameDecrypted { message_id, .. }
        | Action::UnsupportedMessage { message_id, .. } => message_id == id,
        _ => false,
    })
}

impl Opened {
    pub fn new(store: Arc<Store>) -> Self {
        Self::kept_in(Arc::new(InboxStore::Native(store)))
    }

    /// Drive one event, recording its answer before the session or plaintext can leave.
    pub fn handle_event(
        &mut self,
        orch: &mut Orchestrator,
        event: IncomingEvent,
    ) -> Result<Vec<Action>, String> {
        self.settle()?;
        // Read first: an error leaves the event undone rather than its answer lost.
        let again = self.unhandled_at(&event)?;
        let late = Late::with(&event);
        let actions = match self.processed_before(&event)? {
            Some(message_id) => vec![Action::DuplicateDropped {
                message_id,
                recorded: true,
            }],
            None => orch.handle_event(event),
        };
        let mut actions = self.answer(orch, actions, late)?;
        self.hand_out_again(again, &mut actions);
        Ok(actions)
    }

    /// Keep a receiving open's actions before the caller persists its prekeys. On a
    /// write error, retry with the same open: its metadata and the retained answer survive.
    pub fn keep_receiving(
        &mut self,
        orch: &mut Orchestrator,
        open: &mut super::orchestrator::ReceivingOpen,
    ) -> Result<(), String> {
        self.settle()?;
        open.actions = self.answer(orch, std::mem::take(&mut open.actions), Late::Bring)?;
        Ok(())
    }
}
