//! Whether a picture is one whole picture and nothing else.
//!
//! A picture's first bytes prove little: a program or an archive can follow them. The file is
//! walked from its first part to its last, and the last part must end the file.

use flate2::Crc;

/// The closing record of a zip, and how far from the end a zip reader looks for it.
const ZIP_END: &[u8] = b"PK\x05\x06";
const ZIP_REACH: usize = 65_557;

const WEBP_PARTS: &[&[u8]] = &[
    b"VP8 ", b"VP8L", b"VP8X", b"ALPH", b"ANIM", b"ANMF", b"ICCP", b"EXIF", b"XMP ",
];

/// Whether `content` is a whole picture of the kind `extension` names.
#[must_use]
pub fn is_whole(extension: &str, content: &[u8]) -> bool {
    let whole = match extension {
        "png" => png(content),
        "jpg" | "jpeg" => jpeg(content),
        "gif" => gif(content),
        "webp" => webp(content),
        _ => None,
    };
    whole.is_some() && !reads_as_a_zip(content)
}

fn reads_as_a_zip(content: &[u8]) -> bool {
    content[content.len().saturating_sub(ZIP_REACH)..]
        .windows(ZIP_END.len())
        .any(|part| part == ZIP_END)
}

fn png(content: &[u8]) -> Option<()> {
    let mut rest = content.strip_prefix(b"\x89PNG\r\n\x1a\n")?;
    let (mut first, mut data) = (true, false);
    loop {
        let size = usize::try_from(u32::from_be_bytes(rest.get(..4)?.try_into().ok()?)).ok()?;
        let body = rest.get(4..size.checked_add(8)?)?;
        let sum = rest.get(size + 8..size.checked_add(12)?)?;
        let kind = &body[..4];
        let mut crc = Crc::new();
        crc.update(body);
        let sound = crc.sum().to_be_bytes() == sum && kind.iter().all(u8::is_ascii_alphabetic);
        if !sound || first != (kind == b"IHDR") {
            return None;
        }
        first = false;
        data |= kind == b"IDAT";
        rest = &rest[size + 12..];
        if kind == b"IEND" {
            return (size == 0 && data && rest.is_empty()).then_some(());
        }
    }
}

fn jpeg(content: &[u8]) -> Option<()> {
    let mut rest = content.strip_prefix(b"\xff\xd8")?;
    let (mut frame, mut scan) = (false, false);
    loop {
        rest = rest.strip_prefix(b"\xff")?;
        while let Some(after) = rest.strip_prefix(b"\xff") {
            rest = after;
        }
        let (&marker, after) = rest.split_first()?;
        if marker == 0xd9 {
            return (frame && scan && after.is_empty()).then_some(());
        }
        if matches!(marker, 0x00 | 0x01 | 0xd0..=0xd8) {
            return None;
        }
        let size = usize::from(u16::from_be_bytes(after.get(..2)?.try_into().ok()?));
        if size < 2 {
            return None;
        }
        rest = after.get(size..)?;
        frame |= matches!(marker, 0xc0..=0xcf) && !matches!(marker, 0xc4 | 0xc8 | 0xcc);
        if marker == 0xda {
            scan = true;
            // In the picture's data an `ff` is followed by zero or a restart number.
            let end = rest.windows(2).position(|pair| {
                pair[0] == 0xff && !matches!(pair[1], 0x00 | 0xd0..=0xd7 | 0xff)
            })?;
            rest = &rest[end..];
        }
    }
}

fn gif(content: &[u8]) -> Option<()> {
    let rest = content
        .strip_prefix(b"GIF87a")
        .or_else(|| content.strip_prefix(b"GIF89a"))?;
    let mut rest = rest.get(7 + colors(*rest.get(4)?)..)?;
    let mut picture = false;
    loop {
        let (&kind, after) = rest.split_first()?;
        rest = match kind {
            0x21 => blocks(after.get(1..)?)?,
            0x2c => {
                picture = true;
                blocks(after.get(10 + colors(*after.get(8)?)..)?)?
            }
            0x3b => return (picture && after.is_empty()).then_some(()),
            _ => return None,
        };
    }
}

/// The size of the color table that `flags` announces.
fn colors(flags: u8) -> usize {
    if flags & 0x80 == 0 {
        0
    } else {
        3 << ((flags & 7) + 1)
    }
}

/// What follows a row of counted blocks.
fn blocks(mut rest: &[u8]) -> Option<&[u8]> {
    loop {
        let (&size, after) = rest.split_first()?;
        rest = after.get(usize::from(size)..)?;
        if size == 0 {
            return Some(rest);
        }
    }
}

fn webp(content: &[u8]) -> Option<()> {
    let size = usize::try_from(little(content.get(4..8)?)?).ok()?;
    if !content.starts_with(b"RIFF") || content.get(8..12)? != b"WEBP" || size != content.len() - 8
    {
        return None;
    }
    let (mut rest, mut first, mut picture) = (&content[12..], true, false);
    while !rest.is_empty() {
        let kind = rest.get(..4)?;
        let size = usize::try_from(little(rest.get(4..8)?)?).ok()?;
        let end = size.checked_add(size % 2)?.checked_add(8)?;
        if !WEBP_PARTS.contains(&kind) || (first && !kind.starts_with(b"VP8")) {
            return None;
        }
        first = false;
        picture |= matches!(kind, b"VP8 " | b"VP8L" | b"ANMF");
        rest = rest.get(end..)?;
    }
    picture.then_some(())
}

fn little(four: &[u8]) -> Option<u32> {
    Some(u32::from_le_bytes(four.try_into().ok()?))
}
