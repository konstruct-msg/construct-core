//! Content type 29, `PROFILE`: the name and avatar a person shares with one contact, as their
//! whole state at a version (`edited_at_ms`), inside the ciphertext.
//!
//! `SharedProfile` proto (`construct-protos` `core/envelope.proto`): `display_name` 1,
//! `edited_at_ms` 2, and one of `avatar_set` 3 (an `AvatarRef`: `media_id` 1, `media_url` 2,
//! `media_key` 3, `mime_type` 4) or `avatar_removed` 4. How it reads and when it applies are fixed
//! by `construct-protos/conformance/knst_profile_share.json` (vendored in `tests/conformance/`);
//! until 0.88 iOS, Android and construct-client each carried both
//! (`decisions/profile-share-is-a-typed-versioned-state.md`).

use crate::protobuf_wire::{Value, fields, tag, write_varint};

/// AES-256.
const MEDIA_KEY_LEN: usize = 32;

/// Where an avatar is in the media store and the key that opens it.
#[derive(Clone, PartialEq, Eq)]
pub struct AvatarRef {
    pub media_id: String,
    pub media_url: String,
    pub media_key: Vec<u8>,
    pub mime_type: String,
}

impl std::fmt::Debug for AvatarRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AvatarRef")
            .field("media_id", &self.media_id)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileAvatar {
    /// Download this and replace the avatar.
    Set { avatar: AvatarRef },
    /// The sender has no avatar now: clear it.
    Removed,
    /// Not changed by this profile, or the sender could not upload it: keep what is held.
    Unchanged,
}

/// What a receiver does with the avatar it holds, once a profile is applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AvatarAction {
    Download { avatar: AvatarRef },
    Clear,
    Keep,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedProfile {
    pub display_name: String,
    /// When the sender last changed its name or avatar, Unix ms. Not the send time.
    pub edited_at_ms: u64,
    pub avatar: ProfileAvatar,
}

impl AvatarRef {
    /// `None` for bytes that are not a reference, or one whose key is not 32 bytes. Also what a
    /// contact row keeps as the avatar still to download.
    pub fn read(bytes: &[u8]) -> Option<Self> {
        let mut r = Self {
            media_id: String::new(),
            media_url: String::new(),
            media_key: Vec::new(),
            mime_type: String::new(),
        };
        for field in fields(bytes) {
            match field.ok()? {
                (1, Value::Bytes(b)) => r.media_id = utf8(b)?,
                (2, Value::Bytes(b)) => r.media_url = utf8(b)?,
                (3, Value::Bytes(b)) => r.media_key = b.to_vec(),
                (4, Value::Bytes(b)) => r.mime_type = utf8(b)?,
                (1..=4, _) => return None,
                _ => {}
            }
        }
        (r.media_key.len() == MEDIA_KEY_LEN).then_some(r)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(96);
        put_bytes(&mut out, 1, self.media_id.as_bytes());
        put_bytes(&mut out, 2, self.media_url.as_bytes());
        put_bytes(&mut out, 3, &self.media_key);
        put_bytes(&mut out, 4, self.mime_type.as_bytes());
        out
    }
}

impl SharedProfile {
    /// `None` when the payload is not a `SharedProfile`. An avatar reference whose key is not 32
    /// bytes reads as no change, not as a broken profile.
    pub fn read(payload: &[u8]) -> Option<Self> {
        let mut share = Self {
            display_name: String::new(),
            edited_at_ms: 0,
            avatar: ProfileAvatar::Unchanged,
        };
        for field in fields(payload) {
            match field.ok()? {
                (1, Value::Bytes(b)) => share.display_name = utf8(b)?,
                (2, Value::Varint(v)) => share.edited_at_ms = v,
                // One of 3 and 4: the last one on the wire is the one set.
                (3, Value::Bytes(b)) => {
                    // A malformed reference fails the profile, as a protobuf parser would; one
                    // with a short key is only unusable.
                    let well_formed = fields(b).all(|f| f.is_ok());
                    if !well_formed {
                        return None;
                    }
                    share.avatar = AvatarRef::read(b).map_or(ProfileAvatar::Unchanged, |avatar| {
                        ProfileAvatar::Set { avatar }
                    });
                }
                (4, Value::Varint(v)) => {
                    share.avatar = if v != 0 {
                        ProfileAvatar::Removed
                    } else {
                        ProfileAvatar::Unchanged
                    }
                }
                (1..=4, _) => return None,
                _ => {}
            }
        }
        Some(share)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(160);
        put_bytes(&mut out, 1, self.display_name.as_bytes());
        if self.edited_at_ms != 0 {
            out.push(tag(2, 0));
            write_varint(self.edited_at_ms, &mut out);
        }
        match &self.avatar {
            ProfileAvatar::Set { avatar } => {
                let inner = avatar.encode();
                out.push(tag(3, 2));
                write_varint(inner.len() as u64, &mut out);
                out.extend_from_slice(&inner);
            }
            ProfileAvatar::Removed => out.extend_from_slice(&[tag(4, 0), 1]),
            ProfileAvatar::Unchanged => {}
        }
        out
    }

    /// Whether to apply this profile over the one held, and what then happens to the avatar.
    /// `None`: ignore it whole — it is not newer, so a resend, a redelivery or a reordered queue
    /// cannot put an older name or avatar back. Equal is not newer. `held_edited_at_ms` ≤ 0 means
    /// nothing typed has been applied.
    pub fn decision(&self, held_edited_at_ms: i64) -> Option<AvatarAction> {
        if held_edited_at_ms > 0 && self.edited_at_ms <= held_edited_at_ms as u64 {
            return None;
        }
        Some(match &self.avatar {
            ProfileAvatar::Set { avatar } => AvatarAction::Download {
                avatar: avatar.clone(),
            },
            ProfileAvatar::Removed => AvatarAction::Clear,
            ProfileAvatar::Unchanged => AvatarAction::Keep,
        })
    }

    /// The name the sender chose, if any: not empty, and not the name generated from their id,
    /// which Android sent until 2026-10-02 when its user had set none. The receiver then shows the
    /// username.
    pub fn chosen_name(&self, sender_id: &str) -> Option<String> {
        let name = self.display_name.trim();
        (!name.is_empty() && !construct_rules::names::is_generated(name, sender_id))
            .then(|| name.to_string())
    }
}

fn put_bytes(out: &mut Vec<u8>, number: u8, b: &[u8]) {
    if !b.is_empty() {
        out.push(tag(number, 2));
        write_varint(b.len() as u64, out);
        out.extend_from_slice(b);
    }
}

fn utf8(b: &[u8]) -> Option<String> {
    String::from_utf8(b.to_vec()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const VECTORS: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/conformance/knst_profile_share.json"
    ));

    fn doc() -> serde_json::Value {
        serde_json::from_str(VECTORS).unwrap()
    }

    fn avatar_of(v: &serde_json::Value) -> ProfileAvatar {
        match v {
            serde_json::Value::String(s) if s == "removed" => ProfileAvatar::Removed,
            serde_json::Value::String(s) if s == "unchanged" => ProfileAvatar::Unchanged,
            serde_json::Value::String(s) if s == "set" => ProfileAvatar::Set { avatar: a_ref() },
            v => {
                let s = &v["set"];
                ProfileAvatar::Set {
                    avatar: AvatarRef {
                        media_id: s["media_id"].as_str().unwrap().into(),
                        media_url: s["media_url"].as_str().unwrap().into(),
                        media_key: hex::decode(s["media_key"].as_str().unwrap()).unwrap(),
                        mime_type: s["mime_type"].as_str().unwrap().into(),
                    },
                }
            }
        }
    }

    fn a_ref() -> AvatarRef {
        AvatarRef {
            media_id: "m".into(),
            media_url: "https://media.example/m".into(),
            media_key: vec![7; MEDIA_KEY_LEN],
            mime_type: "image/jpeg".into(),
        }
    }

    #[test]
    fn the_shared_vectors_read_and_write_back() {
        for case in doc()["decode"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let payload = hex::decode(case["payload"].as_str().unwrap()).unwrap();
            let share = SharedProfile::read(&payload).unwrap_or_else(|| panic!("{name}"));
            let want = SharedProfile {
                display_name: case["display_name"].as_str().unwrap().into(),
                edited_at_ms: case["edited_at_ms"].as_u64().unwrap(),
                avatar: avatar_of(&case["avatar"]),
            };
            assert_eq!(share, want, "{name}");
            if name != "short_key_is_unchanged" {
                assert_eq!(share.encode(), payload, "{name}: written back");
            }
        }
    }

    #[test]
    fn the_shared_vectors_apply_only_a_newer_profile() {
        for case in doc()["apply"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let share = SharedProfile {
                display_name: "Alice".into(),
                edited_at_ms: case["edited_at_ms"].as_u64().unwrap(),
                avatar: avatar_of(&case["avatar"]),
            };
            let held = case["held_edited_at_ms"].as_i64().unwrap_or(0);
            let got = share.decision(held);
            let want = match case["avatar_action"].as_str() {
                None => None,
                Some("download") => Some(AvatarAction::Download { avatar: a_ref() }),
                Some("clear") => Some(AvatarAction::Clear),
                Some("keep") => Some(AvatarAction::Keep),
                Some(other) => panic!("{name}: {other}"),
            };
            assert_eq!(got, want, "{name}");
            assert_eq!(got.is_some(), case["result"] == "apply", "{name}");
        }
    }

    #[test]
    fn a_stored_avatar_reference_reads_back() {
        assert_eq!(AvatarRef::read(&a_ref().encode()), Some(a_ref()));
        let short = AvatarRef {
            media_key: vec![7; 16],
            ..a_ref()
        };
        assert_eq!(AvatarRef::read(&short.encode()), None);
        assert_eq!(AvatarRef::read(&[0x0a, 0x09, 0x41]), None);
    }

    #[test]
    fn bytes_that_are_not_a_profile_read_as_nothing() {
        assert_eq!(SharedProfile::read(&[0x0a, 0x05, 0x41]), None, "cut short");
        assert_eq!(
            SharedProfile::read(&[0x0a, 0x01, 0xff]),
            None,
            "a name that is not UTF-8"
        );
        assert_eq!(
            SharedProfile::read(&[0x1a, 0x02, 0x0a, 0x05]),
            None,
            "a broken reference"
        );
        assert_eq!(SharedProfile::read(&[0x10, 0x01]).unwrap().edited_at_ms, 1);
    }

    /// `avatar_removed = false` set explicitly is the oneof's field with nothing removed.
    #[test]
    fn avatar_removed_false_changes_nothing() {
        let read = SharedProfile::read(&[0x0a, 0x01, 0x41, 0x20, 0x00]).unwrap();
        assert_eq!(read.avatar, ProfileAvatar::Unchanged);
        let read = SharedProfile::read(&[0x0a, 0x01, 0x41, 0x20, 0x02]).unwrap();
        assert_eq!(read.avatar, ProfileAvatar::Removed, "any true value");
    }

    #[test]
    fn the_last_avatar_field_on_the_wire_is_the_one_set() {
        let set = SharedProfile {
            display_name: "A".into(),
            edited_at_ms: 1,
            avatar: ProfileAvatar::Set { avatar: a_ref() },
        };
        let mut payload = set.encode();
        payload.extend_from_slice(&[0x20, 0x01]);
        assert_eq!(
            SharedProfile::read(&payload).unwrap().avatar,
            ProfileAvatar::Removed
        );
        let mut payload = vec![0x20, 0x01];
        payload.extend_from_slice(&set.encode());
        assert_eq!(
            SharedProfile::read(&payload).unwrap().avatar,
            ProfileAvatar::Set { avatar: a_ref() }
        );
    }

    #[test]
    fn a_generated_or_empty_name_is_no_name() {
        let id = "14f28d31-5b2a-4c1e-9a3d-6f0e2b7c8d90";
        let mut share = SharedProfile {
            display_name: "  Alice ".into(),
            edited_at_ms: 1,
            avatar: ProfileAvatar::Unchanged,
        };
        assert_eq!(share.chosen_name(id).as_deref(), Some("Alice"));
        share.display_name = "   ".into();
        assert_eq!(share.chosen_name(id), None);
        share.display_name = construct_rules::names::generated(id);
        assert_eq!(share.chosen_name(id), None);
    }

    /// Held 0 is "nothing typed applied yet", so even a profile that states no edit time applies.
    #[test]
    fn with_nothing_held_any_profile_applies() {
        let share = SharedProfile {
            display_name: "A".into(),
            edited_at_ms: 0,
            avatar: ProfileAvatar::Unchanged,
        };
        assert_eq!(share.decision(0), Some(AvatarAction::Keep));
        assert_eq!(share.decision(-1), Some(AvatarAction::Keep));
        assert_eq!(share.decision(1), None);
    }

    #[test]
    fn an_edit_time_past_the_signed_range_still_compares_as_newer() {
        let share = SharedProfile {
            display_name: "A".into(),
            edited_at_ms: u64::MAX,
            avatar: ProfileAvatar::Removed,
        };
        assert_eq!(share.decision(i64::MAX), Some(AvatarAction::Clear));
    }
}
