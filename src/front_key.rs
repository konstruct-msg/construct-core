//! Whether the certificate a VEIL front showed carries the key it is pinned to.
//!
//! The phones hold the TLS, so each checked it on its own, and iOS knew P-256 keys only: a front
//! set up again with a P-384 key was a forged one to the iPhone while Android went through it
//! (2026-12-20). Only the key is looked at. A front's certificate is its own, and who signed it
//! says nothing here; that it holds the key is what the handshake proved.

use sha2::{Digest, Sha256};

use crate::byte_reader::ByteReader;

const INTEGER: u8 = 0x02;
const SEQUENCE: u8 = 0x30;
/// `[0] EXPLICIT`: the version, absent in a v1 certificate.
const VERSION: u8 = 0xA0;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrontKeyCheck {
    Pinned,
    /// Another front, or another key of the same one.
    Another {
        spki: String,
    },
    /// Not a certificate: refuse it as another key.
    Unreadable,
}

/// `certificate`: the first of the chain, DER. `pin`: hex SHA-256 of the key it should have.
pub fn check_front_key(certificate: &[u8], pin: &str) -> FrontKeyCheck {
    match key_hash(certificate) {
        None => FrontKeyCheck::Unreadable,
        Some(spki) if spki.eq_ignore_ascii_case(pin.trim()) => FrontKeyCheck::Pinned,
        Some(spki) => FrontKeyCheck::Another { spki },
    }
}

/// SHA-256 of the SubjectPublicKeyInfo, as the certificate carries it, whatever the key's type.
/// RFC 5280, 4.1: Certificate { TBSCertificate { [0] version, serial, signature, issuer, validity,
/// subject, subjectPublicKeyInfo, … } … }.
fn key_hash(certificate: &[u8]) -> Option<String> {
    let mut rest = certificate;
    let mut certificate = element(&mut rest, SEQUENCE)?.content;
    let mut tbs = element(&mut certificate, SEQUENCE)?.content;
    if tbs.first() == Some(&VERSION) {
        element(&mut tbs, VERSION)?;
    }
    for tag in [INTEGER, SEQUENCE, SEQUENCE, SEQUENCE, SEQUENCE] {
        element(&mut tbs, tag)?;
    }
    let key = element(&mut tbs, SEQUENCE)?;
    Some(hex::encode(Sha256::digest(key.whole)))
}

struct Element<'a> {
    content: &'a [u8],
    /// With its tag and length.
    whole: &'a [u8],
}

/// Takes the next DER element off `rest`, if its tag is this one. As far as a certificate needs:
/// tags of one byte, lengths of up to four more. What runs past the end is `None`.
fn element<'a>(rest: &mut &'a [u8], tag: u8) -> Option<Element<'a>> {
    let mut reader = ByteReader::new(rest);
    if reader.u8().ok()? != tag {
        return None;
    }
    let first = reader.u8().ok()?;
    let (header, length) = if first < 0x80 {
        (2, usize::from(first))
    } else {
        let bytes = usize::from(first & 0x7F);
        if !(1..=4).contains(&bytes) {
            return None;
        }
        let length = reader.take(bytes).ok()?;
        let length = length.iter().fold(0u64, |n, b| n << 8 | u64::from(*b));
        (2 + bytes, usize::try_from(length).ok()?)
    };
    let content = reader.take(length).ok()?;
    let (whole, after) = rest.split_at(header + length);
    *rest = after;
    Some(Element { content, whole })
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;

    /// `openssl req -x509` and `openssl x509 -pubkey | openssl pkey -pubin -outform der | shasum -a
    /// 256`.
    const FRONTS: [(&str, &str, &str); 3] = [
        (
            "P-256",
            "MIIBYDCCAQagAwIBAgIUapTSxgO6HKFbEPjZgRtTNW6NcTcwCgYIKoZIzj0EAwIwFTETMBEGA1UEAwwKZnJv\
             bnQudGVzdDAgFw0yNjEyMjAxMTM0MzRaGA8yMTI2MTEyNjExMzQzNFowFTETMBEGA1UEAwwKZnJvbnQudGVz\
             dDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABHSosuHT1IUpUsc+EUlmLF9TJew2rv+aEoZ1Gl6xhD7FvJG9\
             m4kVoUMXOJfC2/eyhZFgsZHDZn/faPAIlb4kGtWjMjAwMB0GA1UdDgQWBBR6jIb6qwhLYgl8dE/ewB0j/ZIv\
             vTAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0gAMEUCIEiExVWF3zihGB1LEJ3dNeXnITupAOLqa8+Y\
             VaBzessZAiEArzBMW74RarOx/iyQyQ+9i+8IobJzorei+ZQlZK+k4j0=",
            "d1d0396bee80b96599073d6dba618b1d9c8ba5563b17eee0165fb92e921a7a8c",
        ),
        (
            "P-384",
            "MIIBnTCCASOgAwIBAgIUSrIs0ylVdpitVAAJNsv7uAE4eoAwCgYIKoZIzj0EAwIwFTETMBEGA1UEAwwKZnJv\
             bnQudGVzdDAgFw0yNjEyMjAxMTM0MzRaGA8yMTI2MTEyNjExMzQzNFowFTETMBEGA1UEAwwKZnJvbnQudGVz\
             dDB2MBAGByqGSM49AgEGBSuBBAAiA2IABNGHJrV02oCn8EAEuz7oH0zmdetquc1dziaXGihemJ9a5Y+vOy6w\
             81BZEHQHMhZz+7j/W3e6u4UvkqrDFSUrkSNP6RuHGl8zXBf7gRA9RvKl5snfzJ/8PUQLCWaaAKD0F6MyMDAw\
             HQYDVR0OBBYEFM/uh6QEX/zZSTGWkzRqpknvwghPMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDaAAw\
             ZQIxAJ2eLqH0xIGYKoRFuNdDoVwBJxfaAyRgnxmThX6hEv5wAYphkUmNLt4pwGzz10XBugIwSuLKKjzSkOHE\
             3KnOati/LpMauddkOH/mTBHCJgLzpk3ZBKOKkhAcHS3/uuT5H2+j",
            "c970901c2139f9d996343a6683a0f9ee74f889863cb9ff0d26baaa752a161908",
        ),
        (
            "RSA 2048",
            "MIIC7DCCAdSgAwIBAgIUNsYlxv9de3Sg7cvBYBkJ7GNbb+AwDQYJKoZIhvcNAQELBQAwFTETMBEGA1UEAwwK\
             ZnJvbnQudGVzdDAgFw0yNjEyMjAxMTM0MzRaGA8yMTI2MTEyNjExMzQzNFowFTETMBEGA1UEAwwKZnJvbnQu\
             dGVzdDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBANHUqLSJkplsNI7pDMWOFkfUMDDJ9DdiQTzc\
             pTP/UGPIBepPVF20+xRBT364wOLwL/6CSyGzFXKnHdN2dDEV+TrCGsOoJlFxL/zlJjH9Tq4bDSq5sLdvKmib\
             upLv4+Cot5eSmeFHgPyu0brjUxvjXRPwt17CIw7v48P7ByBmRzCXTLjrtfqmnoht+ouwJZ4hYgPSngPp+5j1\
             wSjK053q+GHnaVtm60u4lTBXPO4da6AVCKaKuBy0en3eX6v0+LQHKehrJOZ7EfBvn01opIVuZOzoMjtUWj8n\
             iaNcPpaU16DJqDKn4p+QRVw9Q2vNGRZUo7WOZstEAggO0pe/GbRGMo8CAwEAAaMyMDAwHQYDVR0OBBYEFBcA\
             KLcfF5nEzpqHYQzmvLr+sbusMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBABAwNXWoFi4w\
             KbdZN8h7IUns5zsf2pNwmAdhr2N3OdOXH/vEykzjyPcThrAnVggWPyhxBi8Cify5+ncvMg5iKT1fOto9CW1d\
             N676txOYEx2tSX2MhJu2bMWhyec8SuzKDgAzEW36nGlfpFzaGE0bK29i7yz/9Cg39BnHdFGESlMyBPa6Oelu\
             97nHa5UD88kcCsiXV14R+4uw/U9wtsUV/GpIC7SjwmR4AxfvyHJMc6rWyPEr9zG7UhOat5hNx/BywpS61Lnp\
             hzKRhmHpg/+7YhUqElps+v8wSz3lU1iPBJtBTY3Divc+oC+inGmRB76keWXsvLLrGYeQe1efUTqZ1VU=",
            "880be29648e242125481e2a1b2f1d16ab14d259594ef827aff5eec68eb7b4b00",
        ),
    ];

    fn der(base64: &str) -> Vec<u8> {
        base64::engine::general_purpose::STANDARD
            .decode(base64)
            .expect("base64")
    }

    #[test]
    fn a_front_is_known_by_its_key_whatever_the_keys_type() {
        for (i, (kind, certificate, pin)) in FRONTS.iter().enumerate() {
            let certificate = der(certificate);
            let check = |pin: &str| check_front_key(&certificate, pin);
            assert_eq!(check(pin), FrontKeyCheck::Pinned, "{kind}");
            let typed = format!(" {} ", pin.to_uppercase());
            assert_eq!(check(&typed), FrontKeyCheck::Pinned, "{kind}");
            let spki = pin.to_string();
            let another = FRONTS[(i + 1) % FRONTS.len()].2;
            assert_eq!(check(another), FrontKeyCheck::Another { spki }, "{kind}");
            assert!(matches!(check(""), FrontKeyCheck::Another { .. }));
        }
    }

    /// The certificate comes from whoever answered: cut anywhere, it is no key and no panic.
    #[test]
    fn a_certificate_that_does_not_read_is_no_key() {
        let whole = der(FRONTS[0].1);
        let check = |der: &[u8]| check_front_key(der, FRONTS[0].2);
        for length in 0..whole.len() {
            assert_eq!(check(&whole[..length]), FrontKeyCheck::Unreadable);
        }
        for length in [
            &[0x84, 0xFF, 0xFF, 0xFF, 0xFF][..],
            &[0x88, 1, 1, 1, 1, 1, 1, 1, 1],
            &[0xFF],
            &[0x80],
        ] {
            let mut der = vec![SEQUENCE];
            der.extend_from_slice(length);
            assert_eq!(check(&der), FrontKeyCheck::Unreadable);
        }
        for at in 0..whole.len() {
            let mut changed = whole.clone();
            changed[at] ^= 0xFF;
            check(&changed);
        }
    }

    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag, u8::try_from(content.len()).expect("short")];
        out.extend_from_slice(content);
        out
    }

    /// What a v1 certificate, which names no version, has up to its key.
    fn before_the_key() -> Vec<u8> {
        let mut tbs = tlv(INTEGER, &[1]);
        for _ in 0..4 {
            tbs.extend(tlv(SEQUENCE, &[]));
        }
        tbs
    }

    #[test]
    fn the_version_may_be_absent_and_nothing_else_may() {
        let key = tlv(SEQUENCE, b"the key");
        let pin = hex::encode(Sha256::digest(&key));
        let tbs = [before_the_key(), key].concat();
        let certificate = tlv(SEQUENCE, &tlv(SEQUENCE, &tbs));
        assert_eq!(check_front_key(&certificate, &pin), FrontKeyCheck::Pinned);
        // The tags: of the certificate, its body, the serial, four fields and the key.
        for at in [0, 2, 4, 7, 9, 11, 13, 15] {
            let mut changed = certificate.clone();
            changed[at] ^= 1;
            let check = check_front_key(&changed, &pin);
            assert_eq!(check, FrontKeyCheck::Unreadable, "{at}");
        }
    }

    /// DER writes a length in the fewest bytes and always says it; a looser reading would take
    /// other bytes for the key than the TLS did.
    #[test]
    fn a_length_is_read_as_der_writes_it() {
        let before = before_the_key();
        let key = tlv(SEQUENCE, &vec![7; 128 - 4 - before.len()]);
        let tbs = tlv(SEQUENCE, &[before, key].concat()[..]);
        assert_eq!(tbs.len(), 130 - 2);
        let with = |length: &[u8]| {
            let certificate = [&[SEQUENCE], length, &tbs].concat();
            check_front_key(&certificate, "")
        };
        assert!(matches!(with(&[0x81, 128]), FrontKeyCheck::Another { .. }));
        assert_eq!(with(&[0x80]), FrontKeyCheck::Unreadable, "no length");
        assert_eq!(
            with(&[0x85, 0, 0, 0, 0, 128]),
            FrontKeyCheck::Unreadable,
            "five bytes of it"
        );
    }
}
