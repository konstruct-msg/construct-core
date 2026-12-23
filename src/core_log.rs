//! The core's log, handed to the app.
//!
//! The app gives one `CoreLog` at start; every `tracing` line of this crate at `warn` or `error`
//! goes to it, and lands in the log a tester sends. Until 0.124.0 nothing was subscribed: the
//! lines were written and reached nobody.
//!
//! What may be a line:
//! - `warn` and `error` only. An ordinary conversation writes none (`a_healthy_conversation_…`),
//!   so a line is worth reading. Lower levels are not evaluated.
//! - Something no return value says. An error handed back to the caller is logged by the caller.
//! - Lengths, counts and names of kinds. Never key material, text, or a name a person typed.
//!   Long identifiers are cut here (`shorten`), whoever wrote the line.
//!
//! Lines of other crates are not passed on: what they print was not read with this in mind.
//!
//! Prior art: libsignal hands its lines to a logger the app registers, filtered to its own crates,
//! and discards what that logger throws (`rust/bridge/jni/impl/src/logging.rs`,
//! `rust/bridge/shared/src/logging.rs`); matrix-sdk-crypto-ffi does it with a callback interface
//! (`bindings/matrix-sdk-crypto-ffi/src/logger.rs`).

use std::fmt::{Debug, Write};
use std::sync::{Arc, Once, PoisonError, RwLock};

use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
use tracing::{Event, Level, Metadata, Subscriber};

/// UDL `enum CoreLogLevel`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoreLogLevel {
    Warning,
    Error,
}

/// The app's log threw. UDL `[Error] enum CoreLogError`.
#[derive(Debug, thiserror::Error)]
pub enum CoreLogError {
    #[error("the app's log failed")]
    Failed,
}

#[cfg(feature = "uniffi")]
impl From<uniffi::UnexpectedUniFFICallbackError> for CoreLogError {
    fn from(_: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Failed
    }
}

/// Where the lines go. UDL `callback interface CoreLog`.
///
/// Called from any thread, in the middle of the operation that wrote the line and under the
/// orchestrator's lock: it must be quick and must not call the core.
pub trait CoreLog: Send + Sync {
    fn write(&self, level: CoreLogLevel, area: String, line: String) -> Result<(), CoreLogError>;
}

static LOG: RwLock<Option<Arc<dyn CoreLog>>> = RwLock::new(None);

/// Hand the core's lines to `log` from now on. A second call replaces the first.
pub fn set_core_log(log: Box<dyn CoreLog>) {
    static SUBSCRIBE: Once = Once::new();
    *LOG.write().unwrap_or_else(PoisonError::into_inner) = Some(Arc::from(log));
    SUBSCRIBE.call_once(|| {
        if tracing::subscriber::set_global_default(Lines(to_the_app)).is_err() {
            to_the_app(
                CoreLogLevel::Error,
                "core_log",
                "another tracing subscriber is installed: no line of the core will come".into(),
            );
        }
    });
}

fn to_the_app(level: CoreLogLevel, area: &str, line: String) {
    // Cloned out, so the app's code does not run under this lock.
    let log = LOG
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .as_ref()
        .map(Arc::clone);
    if let Some(log) = log {
        // A log that fails must not fail the message it was about, and there is nowhere to say so.
        let _ = log.write(level, area.to_string(), line);
    }
}

/// The subscriber: this crate's warnings and errors, each as one line, given to `F`.
pub(crate) struct Lines<F>(pub(crate) F);

fn is_ours(module_path: &str) -> bool {
    module_path
        .strip_prefix(env!("CARGO_CRATE_NAME"))
        .is_some_and(|rest| rest.is_empty() || rest.starts_with("::"))
}

fn level_of(metadata: &Metadata<'_>) -> Option<CoreLogLevel> {
    let ours = metadata.module_path().is_some_and(is_ours);
    match *metadata.level() {
        Level::ERROR if ours => Some(CoreLogLevel::Error),
        Level::WARN if ours => Some(CoreLogLevel::Warning),
        _ => None,
    }
}

impl<F: Fn(CoreLogLevel, &str, String) + 'static> Subscriber for Lines<F> {
    fn register_callsite(&self, metadata: &'static Metadata<'static>) -> Interest {
        if level_of(metadata).is_some() {
            Interest::always()
        } else {
            Interest::never()
        }
    }

    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        level_of(metadata).is_some()
    }

    fn max_level_hint(&self) -> Option<tracing::level_filters::LevelFilter> {
        Some(tracing::level_filters::LevelFilter::WARN)
    }

    fn event(&self, event: &Event<'_>) {
        let Some(level) = level_of(event.metadata()) else {
            return;
        };
        let mut line = Line::default();
        event.record(&mut line);
        (self.0)(
            level,
            event.metadata().target(),
            shorten(&(line.message + &line.fields)),
        );
    }

    // The core opens no spans.
    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }
    fn record(&self, _: &Id, _: &Record<'_>) {}
    fn record_follows_from(&self, _: &Id, _: &Id) {}
    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
}

/// `message key=value key=value`.
#[derive(Default)]
struct Line {
    message: String,
    fields: String,
}

impl Visit for Line {
    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        let written = if field.name() == "message" {
            write!(self.message, "{value:?}")
        } else {
            write!(self.fields, " {}={value:?}", field.name())
        };
        debug_assert!(written.is_ok(), "a String takes any write");
    }
}

/// An identifier or a key in a line is at least this long: 32 hex characters is a device id.
const LONG_RUN: usize = 32;
/// What is left of it: enough to follow one device or message through a log.
const KEPT: usize = 8;

/// `line` on one line, with every run of 32 or more characters of hex, UUID or base64 cut to its
/// first eight. Applied to the finished line, so an id inside an error's text is cut too.
fn shorten(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let in_run = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '+' | '/');
    let mut rest = line;
    while let Some(first) = rest.chars().next() {
        let run = rest.find(|c| !in_run(c)).unwrap_or(rest.len());
        if run == 0 {
            // A line break inside a value would read as a line the core did not write.
            out.push(if first.is_control() { ' ' } else { first });
            rest = &rest[first.len_utf8()..];
            continue;
        }
        if run >= LONG_RUN {
            out.push_str(&rest[..KEPT]);
            out.push('…');
        } else {
            out.push_str(&rest[..run]);
        }
        rest = &rest[run..];
    }
    out
}

/// Every line `act` writes on this thread, as `(level, area, line)`.
#[cfg(test)]
pub(crate) fn lines_of<T>(act: impl FnOnce() -> T) -> (T, Vec<(CoreLogLevel, String, String)>) {
    let lines = Arc::new(std::sync::Mutex::new(Vec::new()));
    let kept = Arc::clone(&lines);
    let collector = Lines(move |level, area: &str, line| {
        kept.lock().unwrap().push((level, area.to_string(), line));
    });
    let done = tracing::subscriber::with_default(collector, act);
    let lines = lines.lock().unwrap().clone();
    (done, lines)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEVICE: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn a_line_holds_its_message_and_fields_and_cuts_every_long_identifier() {
        let ((), lines) = lines_of(|| {
            tracing::warn!(
                target: "crypto::keys",
                contact_id = %DEVICE,
                key_id = 4_294_967_295_u32,
                error = %format!("no session with {DEVICE}\nforged line"),
                "not opened"
            );
            tracing::error!("message 2f1c7a52-9f0e-4a53-8a53-0b6d0d3c1a11 lost");
        });
        assert_eq!(
            lines,
            vec![
                (
                    CoreLogLevel::Warning,
                    "crypto::keys".to_string(),
                    "not opened contact_id=01234567… key_id=4294967295 \
                     error=no session with 01234567… forged line"
                        .to_string()
                ),
                (
                    CoreLogLevel::Error,
                    "construct_core::core_log::tests".to_string(),
                    "message 2f1c7a52… lost".to_string()
                ),
            ]
        );
    }

    #[test]
    fn a_run_is_cut_from_thirty_two_characters_and_words_are_left_alone() {
        let short = "a".repeat(31);
        assert_eq!(shorten(&short), short);
        assert_eq!(shorten(&"a".repeat(32)), "aaaaaaaa…");
        assert_eq!(
            shorten("q83vEjRWeJCrze8SNFZ4kKvN7xI0VniQq83vEjRWeJA="),
            "q83vEjRW…="
        );
        assert_eq!(shorten("q83vEjRWeJCrze8/NFZ4kKvN+xI0VniQq83v"), "q83vEjRW…");
        let words = "ключ é: PQ-ratchet session blob, import_session_bytes failed";
        assert_eq!(shorten(words), words);
    }

    #[test]
    fn lower_levels_and_other_crates_are_not_passed_on() {
        let evaluated = std::cell::Cell::new(false);
        let ((), lines) = lines_of(|| {
            tracing::info!(
                x = {
                    evaluated.set(true);
                    1
                },
                "ordinary"
            );
        });
        assert!(lines.is_empty(), "{lines:?}");
        assert!(!evaluated.get(), "a line nobody takes is not built");

        assert!(is_ours("construct_core"));
        assert!(is_ours("construct_core::crypto::keys"));
        assert!(!is_ours("construct_core_other::x"));
        assert!(!is_ours("construct_veil::client"));
    }
}
