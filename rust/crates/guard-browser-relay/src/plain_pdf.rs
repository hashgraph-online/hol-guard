//! Whether a PDF only shows pages.
//!
//! A viewer finds a PDF's objects by offset, so an object may sit anywhere, also inside the data
//! of another one. The whole file is therefore searched for the names of actions and attachments,
//! and so is every compressed stream that opens. Objects packed in a stream Guard cannot open make
//! the file unproven, as an encrypted file does.

use std::io::Read;

use flate2::read::ZlibDecoder;

/// How much compressed data is opened in one file.
const MAX_OPENED: u64 = 64 * 1024 * 1024;
const MAX_STREAMS: usize = 20_000;
/// How much is read in search of the words before a stream, over all streams.
const MAX_WORDS: usize = 64 * 1024 * 1024;

/// Names that run, send, open or carry something, and the one that hides the rest.
const ACTIVE: &[&[u8]] = &[
    b"JavaScript",
    b"Launch",
    b"SubmitForm",
    b"ImportData",
    b"GoToR",
    b"GoToE",
    b"Rendition",
    b"RichMedia",
    b"RichMediaExecute",
    b"EmbeddedFile",
    b"EmbeddedFiles",
    b"FileAttachment",
    b"XFA",
    b"Movie",
    b"Sound",
    b"Encrypt",
];

const PACKED: &[u8] = b"ObjStm";

pub(crate) fn is_plain(content: &[u8]) -> bool {
    if !content.starts_with(b"%PDF-") || active(content) {
        return false;
    }
    let mut left = MAX_OPENED;
    let mut packed = 0;
    let mut streams = 0;
    let mut from = 0;
    let mut words_left = MAX_WORDS;
    let (mut object, mut searched) = (None, 0);
    while let Some(at) = find(&content[from..], b"stream").map(|at| from + at) {
        from = at + b"stream".len();
        if content[..at].ends_with(b"end") {
            continue;
        }
        streams += 1;
        if streams > MAX_STREAMS {
            return false;
        }
        // Only what is new since the last stream is searched, so the whole search is one pass.
        let start = searched.max(2) - 2;
        if let Some(found) = content[start..at]
            .windows(3)
            .rposition(|word| word == b"obj")
        {
            object = Some(start + found + 3);
        }
        searched = at;
        let words = object.map(|object| &content[object..at]);
        let Some(left_over) = words_left.checked_sub(words.map_or(0, <[u8]>::len)) else {
            return false;
        };
        words_left = left_over;
        let holds_objects = match words {
            Some(words) if has_name(words, PACKED) => {
                if !opens(words) {
                    return false;
                }
                packed += 1;
                has_name(words, b"Filter")
            }
            _ => false,
        };
        match inflate(data(&content[from..]), &mut left) {
            Opened::Whole(inner) if active(&inner) => return false,
            Opened::Whole(_) => {}
            Opened::TooMuch => return false,
            Opened::Not if holds_objects => return false,
            Opened::Not => {}
        }
    }
    // Every packed set of objects was one of the streams just opened.
    names(content).filter(|name| name == PACKED).count() == packed
}

enum Opened {
    Whole(Vec<u8>),
    Not,
    TooMuch,
}

fn inflate(data: &[u8], left: &mut u64) -> Opened {
    // A zlib header names its method and is a multiple of 31.
    let zlib = matches!(data, [first, second, ..]
        if first & 0x0f == 8 && (u16::from(*first) << 8 | u16::from(*second)) % 31 == 0);
    if !zlib {
        return Opened::Not;
    }
    let mut inner = Vec::new();
    let mut decoder = ZlibDecoder::new(data);
    let read = (&mut decoder).take(*left + 1).read_to_end(&mut inner);
    // A stream can be long and open to nothing, so what was read counts too.
    let opened = decoder.total_in().max(inner.len() as u64);
    if opened > *left {
        return Opened::TooMuch;
    }
    *left -= opened;
    match read {
        Ok(_) => Opened::Whole(inner),
        // What a damaged stream gave is still searched, since a viewer may show that much.
        Err(_) if active(&inner) => Opened::TooMuch,
        Err(_) => Opened::Not,
    }
}

/// The data after the word `stream` and its line end.
fn data(rest: &[u8]) -> &[u8] {
    let rest = rest.strip_prefix(b"\r").unwrap_or(rest);
    rest.strip_prefix(b"\n").unwrap_or(rest)
}

/// Whether packed objects are stored as they are or in the one compression this module opens.
fn opens(words: &[u8]) -> bool {
    if has_name(words, b"DecodeParms") || has_name(words, b"F") {
        return false;
    }
    if !has_name(words, b"Filter") {
        return true;
    }
    let tight: Vec<u8> = words
        .iter()
        .copied()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    let once = names(words)
        .filter(|name| name.ends_with(b"Decode"))
        .count()
        == 1;
    once && (find(&tight, b"/Filter/FlateDecode").is_some()
        || find(&tight, b"/Filter[/FlateDecode]").is_some())
}

fn active(bytes: &[u8]) -> bool {
    names(bytes).any(|name| ACTIVE.contains(&name.as_slice()))
}

fn has_name(bytes: &[u8], wanted: &[u8]) -> bool {
    names(bytes).any(|name| name == wanted)
}

/// Every name in `bytes`, with its `#41` letters read. A name longer than any wanted one is cut.
fn names(bytes: &[u8]) -> impl Iterator<Item = Vec<u8>> + '_ {
    bytes
        .iter()
        .enumerate()
        .filter(|(_, byte)| **byte == b'/')
        .map(|(at, _)| name(&bytes[at + 1..]))
}

fn name(mut rest: &[u8]) -> Vec<u8> {
    let mut name = Vec::new();
    while let Some((&byte, after)) = rest.split_first() {
        let ends = byte.is_ascii_whitespace() || byte == 0 || b"()<>[]{}/%".contains(&byte);
        if ends || name.len() > 32 {
            break;
        }
        rest = after;
        let escaped = (byte == b'#')
            .then(|| after.get(..2))
            .flatten()
            .and_then(|pair| std::str::from_utf8(pair).ok())
            .and_then(|pair| u8::from_str_radix(pair, 16).ok());
        if let Some(letter) = escaped {
            name.push(letter);
            rest = &after[2..];
        } else {
            name.push(byte);
        }
    }
    name
}

fn find(bytes: &[u8], wanted: &[u8]) -> Option<usize> {
    bytes.windows(wanted.len()).position(|part| part == wanted)
}
