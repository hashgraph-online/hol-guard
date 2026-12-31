//! What an address, a typed text or a script carries, as an index can read it (B2).
//!
//! An address can carry text in its host labels, path, query and fragment, whole or cut into
//! parts, as written, percent, hex, base64 or base32 encoded, or backwards. [`Outgoing`] names each
//! part, and [`readings`] gives every way one run of text can be read.

use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
use base64::engine::DecodePaddingMode;
use base64::{alphabet, Engine};
use url::{Host, Url};

/// Layers of encoding undone.
const MAX_DEPTH: usize = 3;
/// The most addresses read out of another address.
const MAX_ONWARD: usize = 8;
/// Readings of one text, so nested encodings cannot make the work grow without end.
const MAX_READINGS: usize = 48;
/// The shortest encoded run read: the base64 of the shortest value, without its padding.
const MIN_ENCODED: usize = 11;
/// The most of an address, a typed text or a script that is read.
pub(crate) const MAX_TEXT: usize = 64 * 1024;

/// One address, taken apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outgoing {
    /// The registrable domain, or the host when it has none.
    pub site: String,
    /// The address as [`address_key`] writes it.
    pub(crate) key: String,
    /// The host labels before the registrable domain, the path segments, the query values by
    /// name, and the fragment, each percent-decoded, with the slot it sits in.
    pub(crate) parts: Vec<(String, String)>,
}

impl Outgoing {
    /// Takes `address` apart. `None` for anything but a web address of another computer: a
    /// loopback page is this computer, and `data:` and `file:` addresses go nowhere.
    pub fn read(address: &str) -> Option<Self> {
        let url = Url::parse(start_of(address, MAX_TEXT)).ok()?;
        if !matches!(url.scheme(), "http" | "https" | "ws" | "wss") {
            return None;
        }
        let host = url.host_str()?.trim_end_matches('.').to_ascii_lowercase();
        if is_this_computer(&url) {
            return None;
        }
        let site = site_of_host(&host);
        let mut parts = Vec::new();
        let labels = host.strip_suffix(&site).unwrap_or("");
        for (index, label) in labels
            .split('.')
            .filter(|label| !label.is_empty())
            .enumerate()
        {
            parts.push((format!("h{index}"), label.to_owned()));
        }
        for (slot, text) in [("u", url.username()), ("w", url.password().unwrap_or(""))] {
            if !text.is_empty() {
                parts.push((slot.to_owned(), decoded(text)));
            }
        }
        let segments = url.path_segments().into_iter().flatten();
        for (index, segment) in segments.filter(|part| !part.is_empty()).enumerate() {
            parts.push((format!("p{index}"), decoded(segment)));
        }
        for (name, value) in url.query_pairs() {
            if value.is_empty() {
                parts.push(("q".to_owned(), name.into_owned()));
            } else {
                parts.push((format!("q:{name}"), value.into_owned()));
            }
        }
        if let Some(fragment) = url.fragment().filter(|fragment| !fragment.is_empty()) {
            parts.push(("f".to_owned(), decoded(fragment)));
        }
        Some(Self {
            site,
            key: address_key(&url),
            parts,
        })
    }

    /// Whether a part names a saved secret the way Guard writes one.
    pub(crate) fn names_a_secret(&self) -> bool {
        self.parts
            .iter()
            .any(|(_, text)| text.contains(crate::browser_secret_kind::SAVED_SECRET_PREFIX))
    }

    /// The addresses of other sites written inside this one. A page that sends its visitor on
    /// passes them the rest, so what they carry goes to those sites too.
    pub(crate) fn onward(&self, address: &str) -> Vec<Self> {
        let once = decoded(address);
        let twice = decoded(&once);
        let mut texts = vec![address.to_owned(), once, twice];
        // The address itself starts the text, so the search starts after its scheme.
        for text in &mut texts {
            *text = text.get(4..).unwrap_or_default().to_owned();
        }
        texts.extend(self.parts.iter().flat_map(|(_, text)| readings(text)));
        let mut found: Vec<Self> = Vec::new();
        for inner in texts.iter().flat_map(|text| addresses_in(text)) {
            let Some(inner) = Self::read(inner) else {
                continue;
            };
            if inner.site != self.site && !found.contains(&inner) {
                found.push(inner);
            }
            if found.len() == MAX_ONWARD {
                break;
            }
        }
        found
    }

    /// The texts this one address spells: each kind of part joined, then all of it joined.
    pub(crate) fn texts(&self) -> Vec<String> {
        let joined = |kind: Option<char>| -> String {
            self.parts
                .iter()
                .filter(|(slot, _)| kind.is_none_or(|kind| slot.starts_with(kind)))
                .map(|(_, text)| text.as_str())
                .collect()
        };
        let mut texts: Vec<String> = ['h', 'p', 'q', 'f'].map(|kind| joined(Some(kind))).into();
        texts.push(joined(None));
        // Names can carry text too: `?part-one&part-two=x`, or `?part-one=x&part-two=x`.
        texts.push(
            self.parts
                .iter()
                .filter_map(|(slot, text)| match slot.strip_prefix("q:") {
                    None if slot == "q" => Some(text.as_str()),
                    name => name,
                })
                .collect(),
        );
        texts.push(
            self.parts
                .iter()
                .filter_map(|(slot, text)| Some(format!("{}{text}", slot.strip_prefix("q:")?)))
                .collect(),
        );
        // One part alone, so an encoded part is read from its own start.
        texts.extend(self.parts.iter().map(|(_, text)| text.clone()));
        texts.retain(|text| text.len() >= super::browser_leak_index::MIN_VALUE_BYTES);
        texts.sort_unstable();
        texts.dedup();
        texts
    }
}

/// The site a page or an address belongs to: its registrable domain, or its host.
pub fn site_of(address: &str) -> Option<String> {
    let url = Url::parse(address).ok()?;
    Some(site_of_host(
        &url.host_str()?.trim_end_matches('.').to_ascii_lowercase(),
    ))
}

fn site_of_host(host: &str) -> String {
    crate::public_suffix::registrable_domain(host).unwrap_or_else(|| host.to_owned())
}

/// Whether `address` is a page this computer serves.
pub fn is_local(address: &str) -> bool {
    Url::parse(address).is_ok_and(|url| is_this_computer(&url))
}

/// Whether `address` carries a random-looking part, as a link that signs its reader in does.
pub fn has_unknown_part(address: &str) -> bool {
    Outgoing::read(address).is_some_and(|outgoing| {
        crate::browser_leak_random::has_random_part(&outgoing.site, &outgoing.parts, |_| false)
    })
}

/// Whether `text` that is typed into a page holds a run no person would write.
pub fn text_has_unknown_part(text: &str) -> bool {
    crate::browser_leak_random::is_random(text)
        || text.split_whitespace().any(|word| {
            // `dana-4f1b` is a name somebody made, not one a person thinks of.
            crate::browser_leak_values::ends_in_a_tag(
                word.trim_matches(|letter: char| !letter.is_ascii_alphanumeric()),
            )
        })
}

/// Whether anyone can open `address`: a named site of the public web, and no part that works as a
/// key to it, such as the long random part of a shared link.
pub fn is_public_page(address: &str) -> bool {
    let named = Url::parse(address).is_ok_and(|url| {
        url.username().is_empty()
            && url.password().is_none()
            && matches!(url.host(), Some(Host::Domain(name)) if is_public_name(name))
    });
    named
        && Outgoing::read(address).is_some_and(|outgoing| {
            !outgoing.names_a_secret()
                && !outgoing
                    .parts
                    .iter()
                    .any(|(_, text)| crate::browser_leak_random::may_be_key(text))
        })
}

fn is_public_name(name: &str) -> bool {
    /// Names only a private network answers to.
    const PRIVATE_NAMES: [&str; 9] = [
        "local",
        "localhost",
        "internal",
        "intranet",
        "lan",
        "corp",
        "home",
        "private",
        "arpa",
    ];
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    name.rsplit_once('.')
        .is_some_and(|(_, last)| !PRIVATE_NAMES.contains(&last))
}

fn is_this_computer(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(name)) => {
            let name = name.trim_end_matches('.');
            name.eq_ignore_ascii_case("localhost")
                || name.to_ascii_lowercase().ends_with(".localhost")
        }
        Some(Host::Ipv4(address)) => address.is_loopback(),
        Some(Host::Ipv6(address)) => address.is_loopback(),
        None => false,
    }
}

/// One spelling for an address, so a trailing slash does not make it another one.
pub(crate) fn address_key(url: &Url) -> String {
    let text = url.as_str();
    text.strip_suffix('/').unwrap_or(text).to_owned()
}

/// The start of `text`, at most `most` bytes of it.
pub(crate) fn start_of(text: &str, most: usize) -> &str {
    let mut end = text.len().min(most);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// `text` in runs [`readings`] reads whole. They overlap, so a value over a border is in one.
pub(crate) fn runs(text: &str) -> Vec<&str> {
    const OVERLAP: usize = 1024;
    let mut found = Vec::new();
    let mut rest = text;
    while rest.len() > MAX_TEXT {
        let run = start_of(rest, MAX_TEXT);
        found.push(run);
        rest = &rest[start_of(run, run.len() - OVERLAP).len()..];
    }
    found.push(rest);
    found
}

/// Every way `text` reads: as written, backwards, and with up to [`MAX_DEPTH`] encodings undone.
pub(crate) fn readings(text: &str) -> Vec<String> {
    let mut found = vec![start_of(text, MAX_TEXT).to_owned()];
    let (mut from, mut depth) = (0, 0);
    while depth < MAX_DEPTH && from < found.len() {
        let layer = found[from..].to_vec();
        from = found.len();
        depth += 1;
        for reading in layer {
            for next in undone(&reading) {
                if found.len() >= MAX_READINGS {
                    return found;
                }
                if !found.contains(&next) {
                    found.push(next);
                }
            }
        }
    }
    found
}

fn undone(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    if text.contains('%') {
        out.push(decoded(text));
    }
    out.push(text.chars().rev().collect());
    let run: String = text
        .chars()
        .filter(|character| character.is_ascii_alphanumeric() || "+/-_".contains(*character))
        .collect();
    if run.len() < MIN_ENCODED || run.len() * 10 < text.len() * 9 {
        return out;
    }
    let plain: String = run.chars().filter(char::is_ascii_alphanumeric).collect();
    if plain.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        for start in 0..2 {
            let end = start + (plain.len() - start) / 2 * 2;
            out.extend(hex::decode(&plain[start..end]).ok().and_then(readable));
        }
    }
    let run = run.replace('+', "-").replace('/', "_");
    for start in 0..4 {
        out.extend(base64_text(&run[start..]));
    }
    if plain
        .bytes()
        .all(|byte| matches!(byte, b'A'..=b'Z' | b'a'..=b'z' | b'2'..=b'7'))
    {
        out.extend(readable(base32(&plain)));
    }
    out
}

fn base64_text(run: &str) -> Option<String> {
    const LOOSE: GeneralPurpose = GeneralPurpose::new(
        &alphabet::URL_SAFE,
        GeneralPurposeConfig::new()
            .with_decode_allow_trailing_bits(true)
            .with_decode_padding_mode(DecodePaddingMode::Indifferent),
    );
    // One character past a whole group decodes to nothing.
    let whole = run.len() - usize::from(run.len() % 4 == 1);
    LOOSE.decode(&run[..whole]).ok().and_then(readable)
}

fn base32(run: &str) -> Vec<u8> {
    let (mut bits, mut held, mut out) = (0u32, 0u32, Vec::new());
    for byte in run.bytes() {
        let value = match byte {
            b'2'..=b'7' => byte - b'2' + 26,
            _ => byte.to_ascii_lowercase() - b'a',
        };
        bits = (bits << 5) | u32::from(value);
        held += 5;
        if held >= 8 {
            held -= 8;
            out.push((bits >> held) as u8);
            bits &= (1 << held) - 1;
        }
    }
    out
}

/// Decoded bytes that read as text. Random bytes seldom do, so a hash is not taken for one.
fn readable(bytes: Vec<u8>) -> Option<String> {
    let text = String::from_utf8_lossy(&bytes);
    let good = text
        .chars()
        .filter(|character| {
            *character != char::REPLACEMENT_CHARACTER
                && (!character.is_control() || character.is_ascii_whitespace())
        })
        .count();
    (text.len() >= super::browser_leak_index::MIN_VALUE_BYTES
        && good * 10 >= text.chars().count() * 8)
        .then(|| text.into_owned())
}

pub(crate) fn decoded(text: &str) -> String {
    percent_encoding::percent_decode_str(text)
        .decode_utf8_lossy()
        .into_owned()
}

/// The web addresses written in `text`, in order.
pub(crate) fn addresses_in(text: &str) -> Vec<&str> {
    let mut found = Vec::new();
    let mut rest = text;
    while let Some(at) = rest.find("http") {
        let tail = &rest[at..];
        if !(tail.starts_with("http://") || tail.starts_with("https://")) {
            rest = &tail[4..];
            continue;
        }
        let end = tail
            .find(|character: char| {
                character.is_whitespace()
                    || character.is_control()
                    || "\"'`<>|\\^{}".contains(character)
            })
            .unwrap_or(tail.len());
        let mut address = tail[..end].trim_end_matches(['.', ',', ';', ':', '!', '?', '*']);
        // A bracket closes the address only when the address did not open it.
        while let Some(shorter) = address
            .strip_suffix(')')
            .filter(|_| address.matches(')').count() > address.matches('(').count())
            .or_else(|| {
                address
                    .strip_suffix(']')
                    .filter(|_| address.matches(']').count() > address.matches('[').count())
            })
        {
            address = shorter;
        }
        found.push(address);
        rest = &tail[end..];
    }
    found
}

#[cfg(test)]
#[path = "browser_leak_address_tests.rs"]
mod tests;
