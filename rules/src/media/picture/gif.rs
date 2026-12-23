//! <https://www.w3.org/Graphics/GIF/spec-gif89a.txt>

use super::reader::{Reader, little};
use super::{PictureFile, PictureFormat, shown_delay_ms};

const EXTENSION: u8 = 0x21;
const IMAGE: u8 = 0x2C;
const END: u8 = 0x3B;
const GRAPHIC_CONTROL: u8 = 0xF9;
const PLAIN_TEXT: u8 = 0x01;
const APPLICATION: u8 = 0xFF;

pub(super) fn has_signature(data: &[u8]) -> bool {
    data.starts_with(b"GIF89a") || data.starts_with(b"GIF87a")
}

pub(super) fn read(data: &[u8]) -> Option<PictureFile> {
    let mut file = Reader(data);
    let mut bytes = Vec::with_capacity(data.len());
    let mut delays_ms = Vec::new();
    // Belongs to the next picture (or text) only, so it is written with it.
    let mut control: Option<&[u8]> = None;

    let header = file.take(13)?;
    bytes.extend_from_slice(header);
    bytes.extend_from_slice(color_table(&mut file, header[10])?);

    // A missing end marker is common; the file is completed.
    while let Some(marker) = file.byte() {
        match marker {
            END => break,
            IMAGE => {
                let descriptor = file.take(9)?;
                let colors = color_table(&mut file, descriptor[8])?;
                let code_size = file.byte()?;
                let pixels = sub_blocks(&mut file)?;
                let control = control.take();
                if let Some(control) = control {
                    bytes.extend_from_slice(&[EXTENSION, GRAPHIC_CONTROL]);
                    bytes.extend_from_slice(control);
                }
                bytes.push(IMAGE);
                bytes.extend_from_slice(descriptor);
                bytes.extend_from_slice(colors);
                bytes.push(code_size);
                bytes.extend_from_slice(pixels);
                delays_ms.push(shown_delay_ms(control.map_or(0, |c| little(&c[2..4]) * 10)));
            }
            EXTENSION => {
                let label = file.byte()?;
                let body = sub_blocks(&mut file)?;
                match label {
                    GRAPHIC_CONTROL if body.len() == 6 && body[0] == 4 => control = Some(body),
                    PLAIN_TEXT => control = None,
                    APPLICATION => {
                        if let Some(count) = loop_count(body) {
                            bytes.extend_from_slice(&[EXTENSION, APPLICATION, 11]);
                            bytes.extend_from_slice(b"NETSCAPE2.0");
                            bytes.extend_from_slice(&[3, 1, count[0], count[1], 0]);
                        }
                    }
                    _ => {}
                }
            }
            _ => return None,
        }
    }
    if delays_ms.is_empty() {
        return None;
    }
    bytes.push(END);
    Some(PictureFile {
        format: PictureFormat::Gif,
        bytes,
        width: little(&header[6..8]),
        height: little(&header[8..10]),
        delays_ms,
    })
}

fn color_table<'a>(file: &mut Reader<'a>, packed: u8) -> Option<&'a [u8]> {
    if packed & 0x80 == 0 {
        return Some(&[]);
    }
    file.take(3 << ((packed & 0x07) + 1))
}

/// A run of length-prefixed blocks with its closing zero, as it stands in the file.
fn sub_blocks<'a>(file: &mut Reader<'a>) -> Option<&'a [u8]> {
    let from = file.0;
    loop {
        let length = file.byte()?;
        if length == 0 {
            return Some(&from[..from.len() - file.0.len()]);
        }
        file.take(usize::from(length))?;
    }
}

/// The two loop bytes of the application block that carries them, whichever name it goes by.
fn loop_count(body: &[u8]) -> Option<[u8; 2]> {
    let named = body.starts_with(b"\x0BNETSCAPE2.0\x03\x01")
        || body.starts_with(b"\x0BANIMEXTS1.0\x03\x01");
    if !named {
        return None;
    }
    body.get(14..16)?.try_into().ok()
}
