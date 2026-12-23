use super::*;

const SECRET: &[u8] = b"taken at 40.1792 44.4991";

fn says_the_secret(bytes: &[u8]) -> bool {
    bytes.windows(SECRET.len()).any(|w| w == SECRET)
}

// ── GIF ──────────────────────────────────────────────────────────────────────────────────────

fn gif_header(width: u16, height: u16) -> Vec<u8> {
    let mut data = b"GIF89a".to_vec();
    data.extend(width.to_le_bytes());
    data.extend(height.to_le_bytes());
    data.extend([0x80, 0, 0]); // a global table of two colours
    data.extend([255, 0, 0, 0, 0, 255]);
    data
}

fn gif_extension(label: u8, blocks: &[&[u8]]) -> Vec<u8> {
    let mut data = vec![0x21, label];
    for block in blocks {
        data.push(block.len() as u8);
        data.extend_from_slice(block);
    }
    data.push(0);
    data
}

fn gif_control(delay: u16) -> Vec<u8> {
    let [low, high] = delay.to_le_bytes();
    gif_extension(0xF9, &[&[0x04, low, high, 0]])
}

fn gif_image() -> Vec<u8> {
    let mut data = vec![0x2C, 0, 0, 0, 0, 8, 0, 4, 0, 0x80];
    data.extend([1, 2, 3, 4, 5, 6]); // a local table
    data.extend([7, 3, 128, 0, 129, 0]);
    data
}

fn gif_loop(name: &[u8]) -> Vec<u8> {
    gif_extension(0xFF, &[name, &[1, 5, 0]])
}

#[test]
fn a_gif_keeps_its_frames_and_loses_what_is_said_beside_them() {
    let picture = [
        gif_header(8, 4),
        gif_loop(b"NETSCAPE2.0"),
        gif_control(5),
        gif_image(),
        gif_control(20),
        gif_image(),
        vec![0x3B],
    ]
    .concat();
    let sent = [
        gif_header(8, 4),
        gif_loop(b"NETSCAPE2.0"),
        gif_extension(0xFE, &[SECRET]),
        gif_extension(0xFF, &[b"XMP DataXMP", SECRET]),
        gif_control(5),
        gif_image(),
        gif_control(20),
        gif_extension(0xFE, &[SECRET]),
        gif_image(),
        vec![0x3B],
        SECRET.to_vec(),
    ]
    .concat();
    assert_eq!(
        read(&sent),
        Some(PictureFile {
            format: PictureFormat::Gif,
            bytes: picture.clone(),
            width: 8,
            height: 4,
            delays_ms: vec![50, 200],
        })
    );
    assert_eq!(read(&picture).unwrap().bytes, picture);
}

#[test]
fn the_loop_count_goes_by_either_name_and_no_other() {
    let with = |name| read(&[gif_header(8, 4), gif_loop(name), gif_image()].concat());
    let named = with(b"NETSCAPE2.0").unwrap().bytes;
    assert_eq!(with(b"ANIMEXTS1.0").unwrap().bytes, named);
    let without = read(&[gif_header(8, 4), gif_image()].concat())
        .unwrap()
        .bytes;
    assert_ne!(named, without);
    assert_eq!(with(b"SOMEBODY1.0").unwrap().bytes, without);
}

#[test]
fn a_control_block_belongs_to_the_next_picture_only() {
    let text = gif_extension(0x01, &[SECRET]);
    let file = read(
        &[
            gif_header(8, 4),
            gif_control(30),
            text,
            gif_image(),
            gif_control(40),
            gif_image(),
            gif_image(),
        ]
        .concat(),
    )
    .unwrap();
    assert_eq!(file.delays_ms, [100, 400, 100]);
    let clean = [
        gif_header(8, 4),
        gif_image(),
        gif_control(40),
        gif_image(),
        gif_image(),
        vec![0x3B],
    ];
    assert_eq!(file.bytes, clean.concat());
}

#[test]
fn a_delay_of_ten_milliseconds_or_less_is_shown_as_a_hundred() {
    let delay = |stated| {
        read(&[gif_header(8, 4), gif_control(stated), gif_image()].concat())
            .unwrap()
            .delays_ms
    };
    assert_eq!(delay(0), [100]);
    assert_eq!(delay(1), [100]);
    assert_eq!(delay(2), [20]);
    assert_eq!(delay(300), [3000]);
}

// ── WebP ─────────────────────────────────────────────────────────────────────────────────────

const ALPHA: u8 = 0x10;
const ANIMATION: u8 = 0x02;
/// ICC, alpha, EXIF, XMP, animation and both reserved ends.
const EVERY_FLAG: u8 = 0xFF;

fn piece(name: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let mut data = name.to_vec();
    data.extend((body.len() as u32).to_le_bytes());
    data.extend_from_slice(body);
    if body.len() % 2 == 1 {
        data.push(0);
    }
    data
}

fn webp(chunks: &[Vec<u8>]) -> Vec<u8> {
    let body = chunks.concat();
    let mut data = b"RIFF".to_vec();
    data.extend((body.len() as u32 + 4).to_le_bytes());
    data.extend(b"WEBP");
    data.extend(body);
    data
}

fn canvas(flags: u8, reserved: u8, width: u32, height: u32) -> Vec<u8> {
    let mut body = vec![flags, reserved, reserved, reserved];
    body.extend(&(width - 1).to_le_bytes()[..3]);
    body.extend(&(height - 1).to_le_bytes()[..3]);
    piece(b"VP8X", &body)
}

fn webp_frame(delay: u32, pieces: &[Vec<u8>]) -> Vec<u8> {
    let mut body = vec![0, 0, 0, 0, 0, 0, 7, 0, 0, 3, 0, 0];
    body.extend(&delay.to_le_bytes()[..3]);
    body.push(1);
    body.extend(pieces.concat());
    piece(b"ANMF", &body)
}

fn exif(orientation: u8, is_big: bool) -> Vec<u8> {
    let mut data = Vec::new();
    let short = |v: u16| {
        if is_big {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        }
    };
    let long = |v: u32| {
        if is_big {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        }
    };
    data.extend(if is_big { b"MM" } else { b"II" });
    data.extend(short(42));
    data.extend(long(8));
    data.extend(short(2));
    // The camera's name, then the orientation.
    for (tag, kind, value) in [(0x010Fu16, 2u16, 0u16), (0x0112, 3, orientation.into())] {
        data.extend(short(tag));
        data.extend(short(kind));
        data.extend(long(1));
        data.extend(short(value));
        data.extend([0, 0]);
    }
    data.extend(long(0));
    data.extend_from_slice(SECRET);
    data
}

/// Lossless, 60×30.
fn lossless() -> Vec<u8> {
    let bits = 59u32 | 29 << 14;
    piece(b"VP8L", &[&[0x2F][..], &bits.to_le_bytes()].concat())
}

/// Lossy, 60×30.
fn lossy() -> Vec<u8> {
    piece(b"VP8 ", &[0, 0, 0, 0x9D, 0x01, 0x2A, 60, 0, 30, 0])
}

fn animated(width: u32, height: u32) -> Vec<u8> {
    webp(&[
        canvas(ANIMATION, 0, width, height),
        piece(b"ANIM", &[0; 6]),
        webp_frame(80, &[lossless()]),
        webp_frame(80, &[lossless()]),
    ])
}

#[test]
fn an_animated_webp_keeps_its_frames_and_loses_what_is_said_beside_them() {
    let anim = piece(b"ANIM", &[1, 2, 3, 4, 7, 0]);
    let alpha = piece(b"ALPH", &[1, 2, 3]);
    let picture = webp(&[
        canvas(0x20 | ALPHA | ANIMATION, 0, 8, 4),
        piece(b"ICCP", b"profile"),
        anim.clone(),
        webp_frame(80, &[alpha.clone(), lossy()]),
        webp_frame(10, &[lossless()]),
    ]);
    let note = || piece(b"NOTE", SECRET);
    let sent = [
        webp(&[
            canvas(EVERY_FLAG, 9, 8, 4),
            piece(b"ICCP", b"profile"),
            note(),
            anim,
            webp_frame(80, &[note(), alpha, lossy(), note()]),
            webp_frame(10, &[lossless()]),
            piece(b"EXIF", &exif(6, false)),
            piece(b"XMP ", SECRET),
        ]),
        SECRET.to_vec(),
    ]
    .concat();
    let file = read(&sent).unwrap();
    assert!(!says_the_secret(&file.bytes));
    assert_eq!(
        file,
        PictureFile {
            format: PictureFormat::WebP,
            bytes: picture.clone(),
            width: 8,
            height: 4,
            delays_ms: vec![80, 100],
        }
    );
    assert_eq!(read(&picture).unwrap().bytes, picture);
}

#[test]
fn a_still_webp_keeps_its_orientation_and_nothing_else_of_its_exif() {
    let with = |block: &[u8]| {
        read(&webp(&[
            canvas(ALPHA, 0, 60, 30),
            piece(b"ALPH", &[1]),
            lossy(),
            piece(b"EXIF", block),
        ]))
        .unwrap()
    };
    for block in [
        exif(6, false),
        exif(6, true),
        [b"Exif\0\0".to_vec(), exif(6, true)].concat(),
    ] {
        let file = with(&block);
        assert!(!says_the_secret(&file.bytes));
        let kept = file.bytes.len() - 26;
        assert_eq!(&file.bytes[kept - 8..kept - 4], b"EXIF");
        assert_eq!(file.bytes[kept + 18], 6);
        assert_eq!(read(&file.bytes), Some(file.clone()));
        assert_eq!(file.bytes[20], ALPHA | 0x08);
        assert_eq!((file.width, file.height), (60, 30));
        assert_eq!(file.delays_ms.len(), 1);
    }
    let upright = webp(&[canvas(ALPHA, 0, 60, 30), piece(b"ALPH", &[1]), lossy()]);
    for block in [exif(1, false), exif(9, false), SECRET.to_vec(), Vec::new()] {
        assert_eq!(with(&block).bytes, upright);
    }
}

#[test]
fn a_simple_webp_says_its_size_in_the_picture() {
    for picture in [lossy(), lossless()] {
        let sent = webp(&[picture.clone(), piece(b"NOTE", SECRET)]);
        let file = read(&sent).unwrap();
        assert_eq!((file.width, file.height), (60, 30));
        assert_eq!(file.bytes, webp(&[picture]));
        assert!(!file.is_animated());
    }
}

#[test]
fn a_webp_without_what_it_announces_is_refused() {
    let head = || canvas(ANIMATION, 0, 8, 4);
    let anim = || piece(b"ANIM", &[0; 6]);
    for broken in [
        webp(&[head(), anim()]),
        webp(&[head(), webp_frame(80, &[lossless()])]),
        webp(&[head(), anim(), webp_frame(80, &[])]),
        webp(&[head(), anim(), webp_frame(80, &[piece(b"ALPH", &[1])])]),
        webp(&[canvas(0, 0, 8, 4)]),
        webp(&[piece(b"NOTE", SECRET), lossy()]),
        webp(&[]),
    ] {
        assert_eq!(read(&broken), None);
    }
}

// ── Both ─────────────────────────────────────────────────────────────────────────────────────

#[test]
fn a_canvas_over_the_limit_is_kept_and_not_played() {
    let plays = |data: &[u8]| {
        let file = read(data).unwrap();
        assert!(file.is_animated());
        file.plays()
    };
    let gif = |w, h| [gif_header(w, h), gif_image(), gif_image()].concat();
    assert!(plays(&gif(4096, 4096)));
    assert!(!plays(&gif(4097, 4096)));
    assert!(!plays(&gif(65535, 65535)));
    assert!(plays(&animated(4096, 4096)));
    assert!(!plays(&animated(1 << 24, 1 << 24)));
    assert!(
        !read(&[gif_header(8, 4), gif_image()].concat())
            .unwrap()
            .plays()
    );
}

#[test]
fn a_file_cut_or_spoiled_anywhere_never_panics() {
    let gif = [
        gif_header(8, 4),
        gif_loop(b"NETSCAPE2.0"),
        gif_control(5),
        gif_image(),
    ]
    .concat();
    let still = webp(&[
        canvas(0, 0, 60, 30),
        lossy(),
        piece(b"EXIF", &exif(6, true)),
    ]);
    for whole in [gif, animated(8, 4), still] {
        assert!(read(&whole).is_some());
        for at in 0..whole.len() {
            read(&whole[..at]);
            for value in [0, 1, 0x7F, 0x80, 0xFF] {
                let mut spoiled = whole.clone();
                spoiled[at] = value;
                if let Some(file) = read(&spoiled) {
                    assert_eq!(
                        read(&file.bytes),
                        Some(file.clone()),
                        "cleaning twice differs"
                    );
                }
            }
        }
        // A file that ends inside a block is not completed.
        assert_eq!(read(&whole[..whole.len() - 2]), None);
    }
    assert_eq!(read(b"RIFF\xFF\xFF\xFF\xFFWEBP"), None);
    assert_eq!(read(b""), None);
}
