//! Whether a Word, Excel or PowerPoint file only holds text, tables and pictures.
//!
//! The file is a zip. Every part must be of a kind on a short list, so a macro, a control or a
//! file inside the file is not one. A part may point outside only with an ordinary link: a
//! template, picture or data source fetched on opening is not plain.

use std::collections::HashSet;
use std::io::Read;

use flate2::read::DeflateDecoder;
use flate2::Crc;

use crate::plain_picture;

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
    "<!doctype",
    "<!entity",
    // Both can split a word on this list.
    "<![cdata[",
    "<!--",
];

/// The one kind of outside link a reader follows only by a click.
const LINKS: &[&str] = &[
    "http://schemas.openxmlformats.org/officedocument/2006/relationships/hyperlink",
    "http://purl.oclc.org/ooxml/officedocument/relationships/hyperlink",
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
        let part = open(content, entry, name.as_bytes(), &mut left)?;
        let name = name.to_ascii_lowercase();
        if !seen.insert(name.clone()) || !kind_is_plain(&name) || !part_is_plain(&name, part) {
            return None;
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

/// Whether the opened part is what its name says.
fn part_is_plain(name: &str, part: Vec<u8>) -> bool {
    match name.rsplit_once('.').map(|(_, extension)| extension) {
        _ if name.ends_with('/') => part.is_empty(),
        Some("xml" | "rels" | "vml") => String::from_utf8(part)
            .is_ok_and(|text| text_is_plain(name, &text.to_ascii_lowercase())),
        Some(extension @ ("png" | "jpg" | "jpeg" | "gif")) => {
            plain_picture::is_whole(extension, &part)
        }
        // A printer's settings: numbers only, and no viewer runs them.
        _ => true,
    }
}

/// One part, opened. `None` when it is locked, damaged, listed under another name or stored in
/// another way.
fn open(content: &[u8], entry: &[u8], name: &[u8], left: &mut u64) -> Option<Vec<u8>> {
    let (flags, method) = (short(entry, 8)?, short(entry, 10)?);
    let start = long(entry, 42)?;
    let local = content.get(start..)?;
    if flags & 1 != 0 || !local.starts_with(LOCAL) {
        return None;
    }
    let name_end = 30 + usize::from(short(local, 26)?);
    if local.get(30..name_end)? != name {
        return None;
    }
    let data = name_end + usize::from(short(local, 28)?);
    let packed = local.get(data..data.checked_add(long(entry, 20)?)?)?;
    let mut part = Vec::new();
    match method {
        0 => part.extend_from_slice(packed),
        8 => {
            let mut decoder = DeflateDecoder::new(packed);
            (&mut decoder).take(*left + 1).read_to_end(&mut part).ok()?;
            if decoder.total_in() != packed.len() as u64 {
                return None;
            }
        }
        _ => return None,
    }
    *left = left.checked_sub(part.len() as u64)?;
    let mut crc = Crc::new();
    crc.update(&part);
    (part.len() == long(entry, 24)? && crc.sum().to_le_bytes() == entry.get(16..20)?)
        .then_some(part)
}

fn text_is_plain(name: &str, text: &str) -> bool {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let head = text.split("?>").next().unwrap_or_default();
    let other_letters = head.starts_with("<?xml")
        && head.contains("encoding")
        && !head.contains("utf-8")
        && !head.contains("us-ascii");
    if other_letters || text.contains('\0') {
        return false;
    }
    let Some(read) = without_numbered_letters(text) else {
        return false;
    };
    if RUNS.iter().any(|word| read.contains(word)) || fetches(&read) {
        return false;
    }
    if name.ends_with(".rels") {
        return links_are_plain(text);
    }
    !runs_field(text)
}

/// `text` with its `&#40;` letters read, or `None` when one is not a letter.
fn without_numbered_letters(text: &str) -> Option<String> {
    let mut parts = text.split("&#");
    let mut read = parts.next()?.to_owned();
    for part in parts {
        let (number, rest) = part.split_once(';')?;
        let number = match number.strip_prefix('x') {
            Some(number) => u32::from_str_radix(number, 16),
            None => number.parse(),
        };
        read.extend(char::from_u32(number.ok()?)?.to_lowercase());
        read.push_str(rest);
    }
    Some(read)
}

/// Whether a cell calls the function that loads an address.
fn fetches(text: &str) -> bool {
    text.split("webservice")
        .skip(1)
        .any(|rest| rest.trim_start().starts_with('('))
}

/// Whether everything outside the file that `text` names is an ordinary link.
fn links_are_plain(text: &str) -> bool {
    // A value written in numbered letters could spell another kind.
    !text.contains("&#")
        && text.split('<').skip(1).all(|tag| {
            if tag.starts_with(['/', '?']) {
                return true;
            }
            let Some(values) = attributes(tag) else {
                return false;
            };
            let value = |wanted| values.iter().find(|(name, _)| *name == wanted);
            match value("targetmode") {
                None => true,
                Some((_, "internal")) => true,
                Some((_, "external")) => {
                    value("type").is_some_and(|(_, kind)| LINKS.contains(kind))
                }
                Some(_) => false,
            }
        })
}

/// How many attributes one tag may have. Office writes a few dozen, most of them on the tag that
/// names a part's namespaces.
const MAX_ATTRIBUTES: usize = 256;

/// The attributes of one opening tag, without their prefixes. `None` when it is not well formed.
fn attributes(tag: &str) -> Option<Vec<(&str, &str)>> {
    let space = |letter: char| letter.is_ascii_whitespace();
    let mut rest = &tag[tag.find(|letter| space(letter) || matches!(letter, '/' | '>'))?..];
    let mut found: Vec<(&str, &str)> = Vec::new();
    let mut names = HashSet::new();
    loop {
        let next = rest.trim_start_matches(space);
        if let Some(after) = next.strip_prefix("/>").or_else(|| next.strip_prefix('>')) {
            return after.trim_matches(space).is_empty().then_some(found);
        }
        if next.len() == rest.len() {
            return None;
        }
        let (name, after) = next.split_once('=')?;
        let name = name.trim_end_matches(space);
        let name = name.rsplit_once(':').map_or(name, |(_, name)| name);
        let after = after.trim_start_matches(space);
        let quote = after
            .chars()
            .next()
            .filter(|mark| matches!(mark, '"' | '\''))?;
        let (value, after) = after[1..].split_once(quote)?;
        let odd =
            name.is_empty() || name.contains(|letter| space(letter) || "'\"/>".contains(letter));
        if odd || found.len() == MAX_ATTRIBUTES || !names.insert(name) {
            return None;
        }
        found.push((name, value));
        rest = after;
    }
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
