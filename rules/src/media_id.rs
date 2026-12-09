//! A server media id, the only name a history blob may take on disk.

/// `8-4-4-4-12` hex digits with dashes, either case. The id is not normalised: a file name and a
/// message body must match byte for byte.
#[must_use]
pub fn is_media_id(id: &str) -> bool {
    let b = id.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, &c)| match i {
            8 | 13 | 18 | 23 => c == b'-',
            _ => c.is_ascii_hexdigit(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_server_id_is_thirty_six_hex_digits_and_dashes() {
        assert!(is_media_id("00000000-0000-4000-8000-000000000078"));
        assert!(is_media_id(
            "00000000-0000-4000-8000-000000000078".to_ascii_uppercase()
        ));
        assert!(!is_media_id("00000000-0000-4000-8000-000000000078/../x"));
        assert!(!is_media_id("not-a-uuid"));
    }
}
