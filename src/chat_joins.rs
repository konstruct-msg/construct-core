//! The body of a `ContentType::ChatJoins` frame (construct-protos `ChatJoins`): the whole list of
//! joined chats, from one device of a person to another. What the list means is
//! `construct_rules::chat::joins`; the bytes are pinned by `conformance/knst_chat_joins.json`.

use construct_rules::chat::joins::{Join, Joins};

use crate::history::records::{dashed, raw};
use crate::protobuf_wire::{FieldWriter, Malformed, Value, fields};

const JOINS: u32 = 1;

const PAST_ACCOUNT: u32 = 1;
const NEXT_ACCOUNT: u32 = 2;
const REVISION: u32 = 3;
const CONTINUED_AT_MS: u32 = 4;

/// The list as it travels; `None` when an account in it is no UUID.
pub fn encode(joins: &Joins) -> Option<Vec<u8>> {
    let mut list = FieldWriter::default();
    for join in joins.records() {
        let mut w = FieldWriter::default();
        w.bytes(PAST_ACCOUNT, &raw(&join.past_account)?);
        if let Some(next) = &join.next_account {
            w.bytes(NEXT_ACCOUNT, &raw(next)?);
        }
        w.varint(REVISION, u64::from(join.revision));
        w.int(CONTINUED_AT_MS, join.continued_at_ms);
        list.always_bytes(JOINS, &w.out);
    }
    Some(list.out)
}

/// `None` for bytes that are no such list, as a whole: half of what another device says is not
/// what it says. Fields this build does not know are skipped.
pub fn decode(body: &[u8]) -> Option<Joins> {
    read(body).ok()
}

fn read(body: &[u8]) -> Result<Joins, Malformed> {
    let mut records = Vec::new();
    for field in fields(body) {
        if let (JOINS, value) = field? {
            let Value::Bytes(join) = value else {
                return Err(Malformed);
            };
            records.push(read_join(join)?);
        }
    }
    Ok(records.into_iter().collect())
}

fn read_join(body: &[u8]) -> Result<Join, Malformed> {
    let mut past_account = None;
    let mut next_account = None;
    let mut revision = 0;
    let mut continued_at_ms = 0;
    for field in fields(body) {
        match field? {
            (PAST_ACCOUNT, Value::Bytes(id)) => past_account = Some(dashed(id).ok_or(Malformed)?),
            (NEXT_ACCOUNT, Value::Bytes([])) => next_account = None,
            (NEXT_ACCOUNT, Value::Bytes(id)) => next_account = Some(dashed(id).ok_or(Malformed)?),
            (REVISION, Value::Varint(v)) => revision = u32::try_from(v).map_err(|_| Malformed)?,
            (CONTINUED_AT_MS, Value::Varint(v)) => continued_at_ms = v as i64,
            (PAST_ACCOUNT..=CONTINUED_AT_MS, _) => return Err(Malformed),
            _ => {}
        }
    }
    Ok(Join {
        past_account: past_account.ok_or(Malformed)?,
        next_account,
        revision,
        continued_at_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protobuf_wire::{bytes_field, varint_field};

    const A: [u8; 16] = [0xaa; 16];
    const B: [u8; 16] = [0xbb; 16];

    /// The payloads `protoc` made from the proto read as the vectors say, and are what we write.
    /// Mutation: swap two field numbers, or drop `continued_at_ms` on either side.
    #[test]
    fn the_shared_vectors_read_and_write_alike() {
        let root: serde_json::Value = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/conformance/knst_chat_joins.json"
        )))
        .unwrap();
        let account = |name: &serde_json::Value| {
            let name = name.as_str()?;
            Some(root["accounts"][name].as_str().unwrap().to_owned())
        };
        let cases = root["decode"].as_array().unwrap();
        assert!(cases.len() >= 2, "vectors look truncated");
        for case in cases {
            let said: Joins = case["records"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| Join {
                    past_account: account(&r[0]).unwrap(),
                    next_account: account(&r[1]),
                    revision: r[2].as_u64().unwrap() as u32,
                    continued_at_ms: r[3].as_i64().unwrap(),
                })
                .collect();
            let payload = hex::decode(case["payload"].as_str().unwrap()).unwrap();
            assert_eq!(decode(&payload).as_ref(), Some(&said), "{}", case["name"]);
            assert_eq!(encode(&said), Some(payload), "{}", case["name"]);
        }
    }

    /// One bad record refuses the list. Mutation: skip a record that does not read, cut the
    /// revision to 32 bits, or let a field of another wire type pass.
    #[test]
    fn a_damaged_list_is_refused_whole() {
        let good = [
            bytes_field(1, &A),
            bytes_field(2, &B),
            varint_field(3, 1),
            varint_field(4, 5),
        ]
        .concat();
        let list = |second: &[Vec<u8>]| {
            decode(&[bytes_field(1, &good), bytes_field(1, &second.concat())].concat())
        };
        let revision = varint_field(3, 1);
        assert!(list(&[bytes_field(1, &B), revision.clone()]).is_some());
        for (name, second) in [
            ("no account", vec![revision.clone()]),
            (
                "a short account",
                vec![bytes_field(1, &B[1..]), revision.clone()],
            ),
            (
                "a short next account",
                vec![
                    bytes_field(1, &B),
                    bytes_field(2, &A[1..]),
                    revision.clone(),
                ],
            ),
            (
                "a revision over 32 bits",
                vec![bytes_field(1, &B), varint_field(3, (1 << 32) + 1)],
            ),
            (
                "a revision that is no number",
                vec![bytes_field(1, &B), bytes_field(3, b"1")],
            ),
            ("cut short", vec![bytes_field(1, &B)[..9].to_vec()]),
        ] {
            assert_eq!(list(&second), None, "{name}");
        }
        assert_eq!(
            decode(&varint_field(1, 1)),
            None,
            "a record that is a number"
        );
    }

    /// A newer build may say more. Mutation: refuse an unknown field.
    #[test]
    fn a_field_of_a_newer_version_is_skipped() {
        let join = [bytes_field(1, &A), varint_field(3, 1), varint_field(9, 7)].concat();
        let list = [bytes_field(1, &join), bytes_field(8, b"new")].concat();
        assert_eq!(decode(&list).unwrap().records().count(), 1);
    }

    /// Mutation: leave such an account out instead.
    #[test]
    fn an_account_that_is_no_uuid_is_not_sent() {
        let join = |past: &str| Join {
            past_account: past.to_owned(),
            next_account: Some(dashed(&B).unwrap()),
            revision: 1,
            continued_at_ms: 5,
        };
        assert_eq!(encode(&[join("old")].into_iter().collect()), None);
    }
}
