//! <https://developers.google.com/speed/webp/docs/riff_container>

use super::reader::{Reader, little};
use super::{PictureFile, PictureFormat, shown_delay_ms};

const FLAG_ICC: u8 = 0x20;
const FLAG_ALPHA: u8 = 0x10;
const FLAG_EXIF: u8 = 0x08;
const FLAG_ANIMATION: u8 = 0x02;

pub(super) fn has_signature(data: &[u8]) -> bool {
    data.starts_with(b"RIFF") && data.get(8..12) == Some(b"WEBP")
}

pub(super) fn read(data: &[u8]) -> Option<PictureFile> {
    let stated = usize::try_from(little(data.get(4..8)?)).ok()?;
    // The size counts "WEBP" and the chunks; what stands after them is not the picture.
    let mut file = Reader(data.get(12..stated.checked_add(8)?)?);
    let first = chunk(&mut file)?;
    match &first.name {
        b"VP8 " | b"VP8L" => {
            let (width, height) = bitstream_size(&first)?;
            let mut out = Writer::default();
            out.chunk(&first.name, first.body);
            Some(out.finish(width, height, vec![shown_delay_ms(0)]))
        }
        b"VP8X" => extended(first.body, &mut file),
        _ => None,
    }
}

fn extended(head: &[u8], file: &mut Reader) -> Option<PictureFile> {
    let head = head.get(..10)?;
    let is_animated = head[0] & FLAG_ANIMATION != 0;
    let width = little(&head[4..7]) + 1;
    let height = little(&head[7..10]) + 1;

    let mut color_profile = None;
    let mut animation = None;
    let mut orientation = None;
    let mut frames = Vec::new();
    let mut delays_ms = Vec::new();
    let mut still = Vec::new();
    while !file.is_empty() {
        let part = chunk(file)?;
        match &part.name {
            b"ICCP" if color_profile.is_none() => color_profile = Some(part.body),
            b"ANIM" if is_animated && animation.is_none() => animation = Some(part.body.get(..6)?),
            b"ANMF" if is_animated => {
                let (place, picture) = part.body.split_at_checked(16)?;
                let mut frame = place.to_vec();
                for piece in picture_chunks(&mut Reader(picture))? {
                    write_chunk(&mut frame, &piece.name, piece.body);
                }
                delays_ms.push(shown_delay_ms(little(&place[12..15])));
                frames.push(frame);
            }
            b"ALPH" | b"VP8 " | b"VP8L" if !is_animated => still.push(part),
            b"EXIF" => orientation = exif_orientation(part.body),
            _ => {}
        }
    }
    // A turned photo is upright only by this tag. An animation is not turned by any player here.
    let orientation = orientation.filter(|_| !is_animated);

    let mut flags = head[0] & (FLAG_ALPHA | FLAG_ANIMATION);
    if color_profile.is_some() {
        flags |= FLAG_ICC;
    }
    if orientation.is_some() {
        flags |= FLAG_EXIF;
    }
    let mut out = Writer::default();
    let mut clean_head = [0; 10];
    clean_head[0] = flags;
    clean_head[4..].copy_from_slice(&head[4..]);
    out.chunk(b"VP8X", &clean_head);
    if let Some(profile) = color_profile {
        out.chunk(b"ICCP", profile);
    }
    if is_animated {
        if frames.is_empty() {
            return None;
        }
        out.chunk(b"ANIM", animation?);
        for frame in &frames {
            out.chunk(b"ANMF", frame);
        }
    } else {
        for piece in picture_pieces(still)? {
            out.chunk(&piece.name, piece.body);
        }
        delays_ms.push(shown_delay_ms(0));
    }
    if let Some(value) = orientation {
        out.chunk(b"EXIF", &exif_with_orientation(value));
    }
    Some(out.finish(width, height, delays_ms))
}

struct Chunk<'a> {
    name: [u8; 4],
    body: &'a [u8],
}

fn chunk<'a>(file: &mut Reader<'a>) -> Option<Chunk<'a>> {
    let name = file.take(4)?.try_into().ok()?;
    let length = usize::try_from(little(file.take(4)?)).ok()?;
    let body = file.take(length)?;
    // An odd body is padded to even; some writers leave the padding out at the very end.
    if length % 2 == 1 {
        file.byte();
    }
    Some(Chunk { name, body })
}

fn picture_chunks<'a>(file: &mut Reader<'a>) -> Option<Vec<Chunk<'a>>> {
    let mut chunks = Vec::new();
    while !file.is_empty() {
        chunks.push(chunk(file)?);
    }
    picture_pieces(chunks)
}

/// The one bitstream among `chunks`, after the transparency that goes with a lossy one.
fn picture_pieces(chunks: Vec<Chunk>) -> Option<Vec<Chunk>> {
    let mut alpha = None;
    for piece in chunks {
        match &piece.name {
            b"ALPH" if alpha.is_none() => alpha = Some(piece),
            b"VP8 " => return Some(alpha.into_iter().chain([piece]).collect()),
            b"VP8L" => return Some(vec![piece]),
            _ => {}
        }
    }
    None
}

fn bitstream_size(picture: &Chunk) -> Option<(u32, u32)> {
    if &picture.name == b"VP8L" {
        let bits = little(picture.body.get(1..5)?);
        return (picture.body[0] == 0x2F)
            .then_some(((bits & 0x3FFF) + 1, (bits >> 14 & 0x3FFF) + 1));
    }
    let start = picture.body.get(3..10)?;
    (start[..3] == [0x9D, 0x01, 0x2A])
        .then(|| (little(&start[3..5]) & 0x3FFF, little(&start[5..7]) & 0x3FFF))
}

/// The orientation (2 to 8; 1 is upright and says nothing) of an EXIF block's first directory.
fn exif_orientation(body: &[u8]) -> Option<u8> {
    // Some writers keep the JPEG prefix, which does not belong here.
    let tiff = body.strip_prefix(b"Exif\0\0").unwrap_or(body);
    let is_big = match tiff.get(..4)? {
        b"II*\0" => false,
        b"MM\0*" => true,
        _ => return None,
    };
    let number = |at: usize, size: usize| -> Option<u32> {
        let bytes = tiff.get(at..at.checked_add(size)?)?;
        Some(if is_big {
            bytes.iter().fold(0, |v, b| v << 8 | u32::from(*b))
        } else {
            little(bytes)
        })
    };
    let directory = usize::try_from(number(4, 4)?).ok()?;
    let count = usize::try_from(number(directory, 2)?).ok()?;
    for index in 0..count {
        let entry = directory.checked_add(2 + index * 12)?;
        if number(entry, 2)? == 0x0112 {
            let value = number(entry.checked_add(8)?, 2)?;
            return u8::try_from(value).ok().filter(|v| (2..=8).contains(v));
        }
    }
    None
}

/// An EXIF block that says the orientation and nothing else.
fn exif_with_orientation(value: u8) -> [u8; 26] {
    let mut block = *b"II*\0\x08\0\0\0\x01\0\x12\x01\x03\0\x01\0\0\0\0\0\0\0\0\0\0\0";
    block[18] = value;
    block
}

fn write_chunk(out: &mut Vec<u8>, name: &[u8; 4], body: &[u8]) {
    out.extend_from_slice(name);
    // It came out of a file whose own sizes are 32-bit, and grew by at most one padding byte each.
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(body);
    if body.len() % 2 == 1 {
        out.push(0);
    }
}

#[derive(Default)]
struct Writer(Vec<u8>);

impl Writer {
    fn chunk(&mut self, name: &[u8; 4], body: &[u8]) {
        write_chunk(&mut self.0, name, body);
    }

    fn finish(self, width: u32, height: u32, delays_ms: Vec<u32>) -> PictureFile {
        let mut bytes = Vec::with_capacity(self.0.len() + 12);
        bytes.extend_from_slice(b"RIFF");
        bytes.extend_from_slice(&(self.0.len() as u32 + 4).to_le_bytes());
        bytes.extend_from_slice(b"WEBP");
        bytes.extend_from_slice(&self.0);
        PictureFile {
            format: PictureFormat::WebP,
            bytes,
            width,
            height,
            delays_ms,
        }
    }
}
