//! A GIF or WebP that is sent as the file it is.
//!
//! Drawing a picture again and compressing it keeps one frame, so an animated file goes out as it
//! came, and what it says beside the picture has to be taken out of it: comments, EXIF (place, time,
//! camera), XMP, other programs' blocks, anything after the end. [`read`] keeps only the blocks that
//! draw, time and repeat the frames, byte for byte. It does not decode them.
//!
//! The bytes are untrusted on both sides, a picked file as much as a received one: every length is
//! checked against what is there, and a file that ends inside a block is refused.
//!
//! Called by iOS and Desktop (sending, playing) and Android (the same); the Swift `GIFFile` goes with
//! the version of the core that has this (construct-docs todo 453).

mod gif;
mod reader;
mod webp;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PictureFormat {
    Gif,
    WebP,
}

impl PictureFormat {
    pub fn mime_type(self) -> &'static str {
        match self {
            Self::Gif => "image/gif",
            Self::WebP => "image/webp",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PictureFile {
    pub format: PictureFormat,
    /// The file with the picture and nothing else.
    pub bytes: Vec<u8>,
    /// The canvas as the file states it, before an orientation is applied.
    pub width: u32,
    pub height: u32,
    /// How long each frame stays, in order. One entry for a still picture.
    pub delays_ms: Vec<u32>,
}

/// A canvas larger than this is not played. The size is the sender's claim, and every frame costs
/// four bytes a pixel of it.
pub const MAX_PLAYED_PIXELS: u64 = 4096 * 4096;

/// Browsers show a frame of 10 ms or less for 100 ms; files are made for that.
const SHORTEST_DELAY_MS: u32 = 10;
const DELAY_FOR_SHORTER_MS: u32 = 100;

impl PictureFile {
    pub fn is_animated(&self) -> bool {
        self.delays_ms.len() > 1
    }

    /// Whether a client plays it, or shows its first frame.
    pub fn plays(&self) -> bool {
        self.is_animated() && u64::from(self.width) * u64::from(self.height) <= MAX_PLAYED_PIXELS
    }
}

/// `None` when `data` is neither format, or is broken.
pub fn read(data: &[u8]) -> Option<PictureFile> {
    if gif::has_signature(data) {
        gif::read(data)
    } else if webp::has_signature(data) {
        webp::read(data)
    } else {
        None
    }
}

fn shown_delay_ms(stated: u32) -> u32 {
    if stated <= SHORTEST_DELAY_MS {
        DELAY_FOR_SHORTER_MS
    } else {
        stated
    }
}

#[cfg(test)]
mod tests;
