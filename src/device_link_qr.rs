//! The QR codes devices show each other, as text: two that link a device to an account, one that
//! tells a linked device's keys to another later, and one between two people.
//!
//! - Flow A, shown by a device of the account: `konstruct://link?token=…&fp=<hex>&s=<hex>` — `fp`
//!   is [`qr_fingerprint`] of the showing device, `s` the secret the new device proves its keys
//!   under (construct-docs `decisions/devices-of-an-account-sign-each-other.md`); it never goes to
//!   the server.
//! - Flow B, shown by the new device:
//!   `konstruct://link-to-me?id=<device id>&pubkey=<base64>&fp=<hex>&s=<hex>&name=…&platform=…` —
//!   `fp` names the new device's keys, the hybrid one included; the account's device vouches for
//!   exactly those. `s` is a secret as in Flow A, the other way: the account's device proves *its*
//!   keys under it, and the new device knows who let it in (`history::trust::approver`).
//! - The check code, shown by any device of the account: `konstruct://check?id=<device id>&fp=<hex>`
//!   — the device that scans it believes its history from then on (`history::trust::check`). It is
//!   public: it lets nobody in.
//! - The code of whoever takes a chat back from a contact: `konstruct://take-chat?id=<device
//!   id>&fp=<hex>&s=<hex>` — the contact's device gives the chat to the device with those keys, and
//!   `s`, a secret that goes into the key of the transfer, tells the taker's that it is the one that
//!   scanned (construct-docs `decisions/a-contact-hands-over-the-shared-chat.md`).
//!
//! Written and read here once: the codes were built and parsed in Swift, Kotlin and Rust, and a
//! device named "Mac & iPad" cut its own query on iOS while the others read it (construct-ios
//! #354). Hex and base64 are the code's text boundary; nothing else here is text.

use base64::{Engine, engine::general_purpose::STANDARD};

use crate::crypto::device_fingerprint::qr_fingerprint;
use crate::device_id::derive_device_id;

const OFFER: &str = "konstruct://link?";
const JOIN_REQUEST: &str = "konstruct://link-to-me?";
const CHECK: &str = "konstruct://check?";
const TAKE_CHAT: &str = "konstruct://take-chat?";

/// What a scanned code is. No `Debug`: an offer lets its reader into the account.
#[derive(Clone, PartialEq, Eq)]
pub enum LinkQr {
    /// Flow A. `fingerprint` and `secret` are absent from a code older than device certificates:
    /// the device links, unvouched.
    Offer {
        token: String,
        fingerprint: Option<[u8; 32]>,
        secret: Option<[u8; 32]>,
    },
    /// Flow B. Without `fingerprint` the device is let in, unvouched; without `secret`, from an
    /// older build, there is nothing to prove ours under.
    JoinRequest {
        device_id: String,
        identity_public: [u8; 32],
        fingerprint: Option<[u8; 32]>,
        secret: Option<[u8; 32]>,
        name: String,
        platform: String,
    },
}

/// The Flow A code. `fingerprint`: [`qr_fingerprint`] of this device, once it holds a hybrid key.
pub fn offer(token: &str, fingerprint: Option<&[u8; 32]>, secret: &[u8; 32]) -> String {
    let fp = fingerprint
        .map(|fp| format!("&fp={}", hex::encode(fp)))
        .unwrap_or_default();
    format!(
        "{OFFER}token={}{fp}&s={}",
        escape(token),
        hex::encode(secret)
    )
}

/// The Flow B code of the device that holds these keys: its id and fingerprint follow from them.
pub fn join_request(
    identity_public: &[u8; 32],
    hybrid_public: &[u8],
    secret: &[u8; 32],
    name: &str,
    platform: &str,
) -> String {
    format!(
        "{JOIN_REQUEST}id={}&pubkey={}&fp={}&s={}&name={}&platform={}",
        derive_device_id(identity_public),
        escape(&STANDARD.encode(identity_public)),
        hex::encode(qr_fingerprint(identity_public, hybrid_public)),
        hex::encode(secret),
        escape(name),
        escape(platform),
    )
}

/// A device of the account as it showed itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckCode {
    pub device_id: String,
    pub fingerprint: [u8; 32],
}

/// The check code of the device that holds these keys.
pub fn check(identity_public: &[u8; 32], hybrid_public: &[u8]) -> String {
    format!(
        "{CHECK}id={}&fp={}",
        derive_device_id(identity_public),
        hex::encode(qr_fingerprint(identity_public, hybrid_public)),
    )
}

/// The check code in `text`; `None` when it is not one.
pub fn read_check(text: &str) -> Option<CheckCode> {
    let query = text.trim().strip_prefix(CHECK)?;
    Some(CheckCode {
        device_id: value(query, "id").filter(|id| !id.is_empty())?,
        fingerprint: value(query, "fp").and_then(hex32)?,
    })
}

/// A device that waits for a chat a contact hands over. No `Debug`: the secret is the transfer's.
#[derive(Clone, PartialEq, Eq)]
pub struct TakeChatCode {
    pub device_id: String,
    pub fingerprint: [u8; 32],
    pub secret: [u8; 32],
}

/// The code of the device that holds these keys and waits for a contact's chat.
pub fn take_chat(identity_public: &[u8; 32], hybrid_public: &[u8], secret: &[u8; 32]) -> String {
    format!(
        "{TAKE_CHAT}id={}&fp={}&s={}",
        derive_device_id(identity_public),
        hex::encode(qr_fingerprint(identity_public, hybrid_public)),
        hex::encode(secret),
    )
}

/// That code in `text`; `None` when it is not one.
pub fn read_take_chat(text: &str) -> Option<TakeChatCode> {
    let query = text.trim().strip_prefix(TAKE_CHAT)?;
    Some(TakeChatCode {
        device_id: value(query, "id").filter(|id| !id.is_empty())?,
        fingerprint: value(query, "fp").and_then(hex32)?,
        secret: value(query, "s").and_then(hex32)?,
    })
}

/// The link code in `text`; `None` when it is not one. A fingerprint or secret of any shape but 64 hex
/// characters reads as absent, never as a shorter key. A join request whose id is not its key's is
/// not one of ours.
pub fn read(text: &str) -> Option<LinkQr> {
    let text = text.trim();
    if let Some(query) = text.strip_prefix(OFFER) {
        return Some(LinkQr::Offer {
            token: value(query, "token").filter(|t| !t.is_empty())?,
            fingerprint: value(query, "fp").and_then(hex32),
            secret: value(query, "s").and_then(hex32),
        });
    }
    let query = text.strip_prefix(JOIN_REQUEST)?;
    let identity_public: [u8; 32] = STANDARD
        .decode(value(query, "pubkey")?)
        .ok()?
        .try_into()
        .ok()?;
    let device_id = value(query, "id").filter(|id| *id == derive_device_id(&identity_public))?;
    Some(LinkQr::JoinRequest {
        device_id,
        identity_public,
        fingerprint: value(query, "fp").and_then(hex32),
        secret: value(query, "s").and_then(hex32),
        name: value(query, "name")?,
        platform: value(query, "platform")?,
    })
}

/// The first value of `name`, percent-decoded once; `+` is itself.
fn value(query: &str, name: &str) -> Option<String> {
    query
        .split('&')
        .filter_map(|item| item.split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| unescape(value))
}

fn hex32(value: String) -> Option<[u8; 32]> {
    hex::decode(value).ok()?.try_into().ok()
}

/// Everything but RFC 3986 unreserved ASCII, percent-encoded as UTF-8.
fn escape(value: &str) -> String {
    value
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                char::from(b).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// A `%` that begins no escape is itself.
fn unescape(value: &str) -> String {
    let mut out = Vec::with_capacity(value.len());
    let mut rest = value.as_bytes();
    while let [first, tail @ ..] = rest {
        let escaped = (*first == b'%')
            .then(|| hex::decode(tail.get(..2)?).ok())
            .flatten();
        match escaped {
            Some(byte) => {
                out.extend(byte);
                rest = &tail[2..];
            }
            None => {
                out.push(*first);
                rest = tail;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0efeeedecebeae9e8e7e6e5e4e3e2e1e0";
    const FP: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    fn fp() -> [u8; 32] {
        std::array::from_fn(|i| i as u8)
    }

    fn secret() -> [u8; 32] {
        std::array::from_fn(|i| 0xff - i as u8)
    }

    /// A key whose base64 holds every character that must be escaped.
    fn identity() -> [u8; 32] {
        std::array::from_fn(|i| [0xfb, 0xff, 0xbf][i % 3])
    }

    type Key = [u8; 32];
    type Offered = (String, Option<Key>, Option<Key>);
    type Requested = (String, Key, Option<Key>, Option<Key>, String, String);

    fn offered(text: &str) -> Option<Offered> {
        match read(text)? {
            LinkQr::Offer {
                token,
                fingerprint,
                secret,
            } => Some((token, fingerprint, secret)),
            LinkQr::JoinRequest { .. } => None,
        }
    }

    fn requested(text: &str) -> Option<Requested> {
        match read(text)? {
            LinkQr::JoinRequest {
                device_id,
                identity_public,
                fingerprint,
                secret,
                name,
                platform,
            } => Some((
                device_id,
                identity_public,
                fingerprint,
                secret,
                name,
                platform,
            )),
            LinkQr::Offer { .. } => None,
        }
    }

    /// The bytes iOS and Android have shown since construct-ios #354. Mutations that redden it: any
    /// field renamed, dropped or moved.
    #[test]
    fn an_offer_is_the_text_the_released_clients_show() {
        assert_eq!(
            offer("tok-_12", Some(&fp()), &secret()),
            format!("konstruct://link?token=tok-_12&fp={FP}&s={SECRET}")
        );
        assert_eq!(
            offer("t", None, &secret()),
            format!("konstruct://link?token=t&s={SECRET}")
        );
    }

    #[test]
    fn a_join_request_is_the_text_the_released_clients_show() {
        let hybrid = [7u8; 64];
        let id = derive_device_id(&identity());
        let print = hex::encode(qr_fingerprint(&identity(), &hybrid));
        assert_eq!(
            join_request(&identity(), &hybrid, &secret(), "Max's Mac М", "android"),
            format!(
                "konstruct://link-to-me?id={id}&pubkey={}%2B%2F8%3D&fp={print}&s={SECRET}&name=Max%27s%20Mac%20%D0%9C&platform=android",
                "%2B%2F%2B%2F".repeat(10)
            )
        );
    }

    /// Mutation that reddens it: take the last.
    #[test]
    fn the_first_of_two_values_counts() {
        assert_eq!(offered("konstruct://link?token=a&token=b").unwrap().0, "a");
    }

    #[test]
    fn an_offer_reads_back() {
        let text = offer("tok", Some(&fp()), &secret());
        assert_eq!(
            offered(&format!("  {text}\n")),
            Some(("tok".into(), Some(fp()), Some(secret())))
        );
    }

    /// Mutations that redden it: decode `+` as a space (the key breaks); decode twice ("100%25").
    #[test]
    fn a_name_survives_the_trip() {
        for name in ["Pixel & Co", "a+b=c 100%", "100%25", "Максим’s", ""] {
            let text = join_request(&identity(), &[7; 64], &secret(), name, "ios");
            assert_eq!(
                requested(&text),
                Some((
                    derive_device_id(&identity()),
                    identity(),
                    Some(qr_fingerprint(&identity(), &[7; 64])),
                    Some(secret()),
                    name.into(),
                    "ios".into()
                ))
            );
        }
    }

    /// A code written without escapes, as iOS wrote it before #354, still reads.
    #[test]
    fn an_unescaped_key_reads() {
        let id = derive_device_id(&identity());
        let key = STANDARD.encode(identity());
        let text = format!("konstruct://link-to-me?id={id}&pubkey={key}&name=5%&platform=ios");
        let (_, got, fingerprint, secret, name, _) = requested(&text).unwrap();
        assert_eq!(
            (got, fingerprint, secret, name.as_str()),
            (identity(), None, None, "5%")
        );
    }

    /// Mutations that redden it: take a shorter key; read non-hex as zero.
    #[test]
    fn a_value_of_another_shape_is_absent() {
        for s in [&SECRET[2..], "zz", &SECRET.replace('f', "g"), ""] {
            let (_, fingerprint, secret) =
                offered(&format!("konstruct://link?token=t&fp={s}&s={s}")).unwrap();
            assert_eq!((fingerprint, secret), (None, None), "{s}");
        }
        assert_eq!(
            offered("konstruct://link?token=t"),
            Some(("t".into(), None, None))
        );
    }

    #[test]
    fn what_is_not_a_code_is_none() {
        let id = derive_device_id(&identity());
        let key = escape(&STANDARD.encode(identity()));
        let short = escape(&STANDARD.encode([1u8; 31]));
        for text in [
            "konstruct://add?invite=x".to_string(),
            format!("konstruct://link?fp={FP}"),
            "konstruct://link?token=".to_string(),
            format!("konstruct://link-to-me?id={id}&name=a&platform=ios"),
            format!("konstruct://link-to-me?id={id}&pubkey=%%%&name=a&platform=ios"),
            format!("konstruct://link-to-me?id={id}&pubkey={short}&name=a&platform=ios"),
            format!("konstruct://link-to-me?pubkey={key}&name=a&platform=ios"),
            format!("konstruct://link-to-me?id={id}&pubkey={key}&platform=ios"),
            format!("konstruct://link-to-me?id={id}&pubkey={key}&name=a"),
        ] {
            assert!(read(&text).is_none(), "{text}");
        }
    }

    /// Mutations that redden it: a field renamed; a code without either still reads; a link code
    /// reads as a check, or a check as a link.
    #[test]
    fn a_take_chat_code_reads_back_and_is_no_other() {
        let hybrid = [7u8; 64];
        let id = derive_device_id(&identity());
        let print = hex::encode(qr_fingerprint(&identity(), &hybrid));
        let text = take_chat(&identity(), &hybrid, &secret());
        assert_eq!(
            text,
            format!("konstruct://take-chat?id={id}&fp={print}&s={SECRET}")
        );
        let code = read_take_chat(&format!(" {text}\n")).unwrap();
        assert_eq!(code.device_id, id);
        assert_eq!(code.fingerprint, qr_fingerprint(&identity(), &hybrid));
        assert_eq!(code.secret, secret());
        assert!(read(&text).is_none() && read_check(&text).is_none());
        for other in [
            check(&identity(), &hybrid),
            offer("t", Some(&fp()), &secret()),
            format!("konstruct://take-chat?id=&fp={print}&s={SECRET}"),
            format!("konstruct://take-chat?id={id}&s={SECRET}"),
            format!("konstruct://take-chat?id={id}&fp={print}"),
            format!(
                "konstruct://take-chat?id={id}&fp={print}&s={}",
                &SECRET[2..]
            ),
        ] {
            assert!(read_take_chat(&other).is_none(), "{other}");
        }
    }

    /// Mutations that redden it: take a code without its secret or its keys.
    #[test]
    fn a_check_code_reads_back_and_is_no_link() {
        let hybrid = [7u8; 64];
        let id = derive_device_id(&identity());
        let print = hex::encode(qr_fingerprint(&identity(), &hybrid));
        let text = check(&identity(), &hybrid);
        assert_eq!(text, format!("konstruct://check?id={id}&fp={print}"));
        assert_eq!(
            read_check(&format!(" {text}\n")),
            Some(CheckCode {
                device_id: id.clone(),
                fingerprint: qr_fingerprint(&identity(), &hybrid),
            })
        );
        assert!(read(&text).is_none());
        for other in [
            join_request(&identity(), &hybrid, &secret(), "a", "ios"),
            offer("t", Some(&fp()), &secret()),
            format!("konstruct://check?id={id}"),
            format!("konstruct://check?id=&fp={print}"),
            format!("konstruct://check?fp={print}"),
            format!("konstruct://check?id={id}&fp={}", &print[2..]),
        ] {
            assert!(read_check(&other).is_none(), "{other}");
        }
    }

    /// The approver pins this key under this id. Mutation that reddens it: take any id.
    #[test]
    fn an_id_that_is_not_the_keys_own_is_refused() {
        let text = join_request(&identity(), &[7; 64], &secret(), "a", "ios");
        let other = derive_device_id(&[1; 32]);
        let swapped = text.replace(&derive_device_id(&identity()), &other);
        assert!(read(&text).is_some());
        assert!(read(&swapped).is_none());
    }
}
