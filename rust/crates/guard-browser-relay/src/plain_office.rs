//! Whether a Word, Excel or PowerPoint file only holds text, tables and pictures.
//!
//! The file is a zip. Every part must be of a kind on a short list, so a macro, a control or a
//! file inside the file is not one. A part may point outside only with an ordinary link: a
//! template, picture or data source fetched on opening is not plain.

use std::collections::HashSet;
use std::io::Read;

use flate2::read::DeflateDecoder;

const END: &[u8] = b"PK\x05\x06";
const ENTRY: &[u8] = b"PK\x01\x02";
const LOCAL: &[u8] = b"PK\x03\x04";
const MAX_PARTS: usize = 4096;
const MAX_OPENED: u64 = 64 * 1024 * 1024;

/// Folders and parts that hold programs, other files or outside data.
const CARRIES: &[&str] = &[
    "vba",
    "activex",
    "embeddings",
    "externallinks",
    "macrosheets",
    "dialogsheets",
    "customui",
    "connections",
    "querytables",
    "webextensions",
    "attachedtoolbars",
];

/// Words in a part's text that name a program part, or a field that runs or fetches.
const RUNS: &[&str] = &[
    "macroenabled",
    "vbaproject",
    "activex",
    "oleobject",
    "webservice(",
    "<!doctype",
    "<!entity",
];

/// Fields of a document that start a program or fetch a file.
const FIELDS: &[&str] = &["dde", "includetext", "includepicture", "database"];

/// `main` is the folder that holds the pages of this kind of document.
pub(crate) fn is_plain(content: &[u8], main: &str) -> bool {
    parts(content).is_some_and(|parts| {
        parts.iter().any(|part| part == "[content_types].xml")
            && parts.iter().any(|part| part.starts_with(main))
    })
}

/// The lowercase names of the parts, when every one of them is plain.
fn parts(content: &[u8]) -> Option<Vec<String>> {
    // An Office program writes no comment, so the closing record is the last thing in the file.
    let end = content.get(content.len().checked_sub(22)?..)?;
    if !content.starts_with(LOCAL) || !end.starts_with(END) {
        return None;
    }
    let count = usize::from(short(end, 10)?);
    let mut at = long(end, 16)?;
    if count == 0 || count > MAX_PARTS || short(end, 4)? != 0 || short(end, 20)? != 0 {
        return None;
    }
    let mut left = MAX_OPENED;
    let mut seen = HashSet::new();
    let mut names = Vec::with_capacity(count);
    for _ in 0..count {
        let entry = content.get(at..)?;
        if !entry.starts_with(ENTRY) {
            return None;
        }
        let length = usize::from(short(entry, 28)?);
        let name = std::str::from_utf8(entry.get(46..46 + length)?).ok()?;
        let name = name.to_ascii_lowercase();
        if !seen.insert(name.clone()) || !kind_is_plain(&name) {
            return None;
        }
        if name.ends_with(".xml") || name.ends_with(".rels") || name.ends_with(".vml") {
            let text = open(content, entry, &mut left)?;
            if !text_is_plain(&name, &text) {
                return None;
            }
        }
        names.push(name);
        at += 46 + length + usize::from(short(entry, 30)?) + usize::from(short(entry, 32)?);
    }
    // Nothing may hide between the list and the closing record.
    (at == content.len() - 22).then_some(names)
}

fn kind_is_plain(name: &str) -> bool {
    let odd = name.contains(['\\', ':', '\0']) || name.starts_with('/') || name.contains("..");
    if odd || CARRIES.iter().any(|word| name.contains(word)) {
        return false;
    }
    let printer = name.contains("/printersettings/") && name.ends_with(".bin");
    let extension = name.rsplit_once('.').map_or("", |(_, extension)| extension);
    printer
        || name.ends_with('/')
        || matches!(
            extension,
            "xml" | "rels" | "vml" | "png" | "jpg" | "jpeg" | "gif"
        )
}

/// One part, opened. `None` when it is locked, damaged or stored in another way.
fn open(content: &[u8], entry: &[u8], left: &mut u64) -> Option<String> {
    let (flags, method) = (short(entry, 8)?, short(entry, 10)?);
    let start = long(entry, 42)?;
    let local = content.get(start..)?;
    if flags & 1 != 0 || !local.starts_with(LOCAL) {
        return None;
    }
    let data = 30 + usize::from(short(local, 26)?) + usize::from(short(local, 28)?);
    let packed = local.get(data..data.checked_add(long(entry, 20)?)?)?;
    let mut text = Vec::new();
    match method {
        0 => text.extend_from_slice(packed),
        8 => {
            DeflateDecoder::new(packed)
                .take(*left + 1)
                .read_to_end(&mut text)
                .ok()?;
        }
        _ => return None,
    }
    *left = left.checked_sub(text.len() as u64)?;
    let text = String::from_utf8(text).ok()?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    Some(text.to_ascii_lowercase())
}

fn text_is_plain(name: &str, text: &str) -> bool {
    let head = text.split("?>").next().unwrap_or_default();
    let other_letters = head.starts_with("<?xml")
        && head.contains("encoding")
        && !head.contains("utf-8")
        && !head.contains("us-ascii");
    if other_letters || text.contains('\0') || RUNS.iter().any(|word| text.contains(word)) {
        return false;
    }
    if name.ends_with(".rels") {
        return links_are_plain(text);
    }
    !runs_field(text)
}

/// Whether everything outside the file that `text` names is an ordinary link.
fn links_are_plain(text: &str) -> bool {
    text.split('<').all(|tag| {
        // An attribute written in numbered letters could spell the word below.
        if tag.contains("&#") {
            return false;
        }
        !tag.contains("external") || tag.contains("/relationships/hyperlink\"")
    })
}

/// Whether a field of the document starts a program or fetches a file. A field's words may be
/// split over several runs, so they are read together.
fn runs_field(text: &str) -> bool {
    let mut words = String::new();
    for tag in text.split('<') {
        let Some((head, body)) = tag.split_once('>') else {
            continue;
        };
        if head.contains("instrtext") && !head.starts_with('/') {
            words.push_str(body);
        } else if head.contains("fldsimple") {
            words.push_str(head);
        }
    }
    words.contains("&#") || FIELDS.iter().any(|field| words.contains(field))
}

fn short(bytes: &[u8], at: usize) -> Option<u16> {
    let pair = bytes.get(at..at + 2)?;
    Some(u16::from_le_bytes(pair.try_into().ok()?))
}

fn long(bytes: &[u8], at: usize) -> Option<usize> {
    let four = bytes.get(at..at + 4)?;
    usize::try_from(u32::from_le_bytes(four.try_into().ok()?)).ok()
}
