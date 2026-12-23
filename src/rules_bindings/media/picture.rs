use crate::rule_state::media::picture;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PictureFile {
    pub mime_type: String,
    pub bytes: Vec<u8>,
    pub width: u32,
    pub height: u32,
    pub delays_ms: Vec<u32>,
    pub plays: bool,
}

pub fn picture_file(data: Vec<u8>) -> Option<PictureFile> {
    picture::read(&data).map(|file| PictureFile {
        mime_type: file.format.mime_type().to_owned(),
        plays: file.plays(),
        bytes: file.bytes,
        width: file.width,
        height: file.height,
        delays_ms: file.delays_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_still_gif_crosses_the_boundary_with_its_own_fields() {
        let mut gif = b"GIF89a\x08\0\x04\0\0\0\0".to_vec();
        gif.extend_from_slice(&[0x2C, 0, 0, 0, 0, 8, 0, 4, 0, 0, 7, 1, 129, 0, 0x3B]);
        let expected = PictureFile {
            mime_type: "image/gif".to_owned(),
            bytes: gif.clone(),
            width: 8,
            height: 4,
            delays_ms: vec![100],
            plays: false,
        };
        assert_eq!(picture_file(gif), Some(expected));
        assert_eq!(picture_file(b"\xFF\xD8\xFF".to_vec()), None);
    }
}
