//! Whether a part of an address looks like random or hidden text (B3).
//!
//! A docs page known by heart has words, versions and dates in it. A key, a session value or text
//! that was encoded some other way does not. On a site the session has not used, Guard cannot tell
//! which of those it is, so only the shape is judged here. A name with a short random ending, such
//! as `ticket-page-4f1b`, counts too: it tells one page, ticket or person from all others.
//!
//! A few public services put a random name of their own in every address. Those are listed by host,
//! place and exact shape in [`is_issued`]. Each is a service that shows nobody which of its
//! addresses were asked for, so an address there tells no attacker anything. Text the agent saw in
//! a private place is still looked for in all of them.

use crate::browser_leak_address::decoded;
use crate::browser_leak_values::{ends_in_a_tag, is_identifier};
use std::collections::HashMap;

/// The shortest run of mixed letters and digits, and of hex digits, that counts.
const MIN_MIXED: usize = 20;
const MIN_HEX: usize = 24;
/// Hosts whose addresses name a published version of code by its commit.
const CODE_HOSTS: [&str; 3] = ["github.com", "gitlab.com", "bitbucket.org"];
const COMMIT_ROUTES: [&str; 8] = [
    "commit", "commits", "tree", "blob", "raw", "blame", "src", "compare",
];
/// The document service puts its own random name for a document in every address.
const DOCUMENT_SITE: &str = "google.com";
const DOCUMENT_ROUTES: [&str; 2] = ["d", "folders"];

/// A run whose letters and digits change kind less often than this is made of words and numbers.
const WORD_LENGTH: usize = 3;

/// Whether one of `parts`, as [`crate::browser_leak_address::Outgoing`] lists them, is random. A record number
/// in a query counts too when `is_unknown` says Guard cannot tell where the value is from. Elsewhere
/// in an address far too many public pages have one.
pub(crate) fn has_random_part(
    site: &str,
    parts: &[(String, String)],
    is_unknown: impl Fn(&str) -> bool,
) -> bool {
    let of = |kind: char| -> Vec<&str> {
        parts
            .iter()
            .filter(|(slot, _)| slot.starts_with(kind))
            .map(|(_, text)| text.as_str())
            .collect()
    };
    let mut host = of('h');
    host.push(site);
    let host = host.join(".");
    let path = of('p');
    parts.iter().any(|(slot, text)| {
        let before = slot
            .strip_prefix('p')
            .and_then(|index| index.parse::<usize>().ok())
            .and_then(|index| path.get(..index));
        let routed = match before {
            Some(before) => {
                CODE_HOSTS.contains(&site)
                    && before
                        .last()
                        .is_some_and(|route| COMMIT_ROUTES.contains(route))
                    && is_sha(text)
                    || site == DOCUMENT_SITE
                        && (before
                            .last()
                            .is_some_and(|route| DOCUMENT_ROUTES.contains(route))
                            || before.ends_with(&["d", "e"]))
                    || is_issued(&host, before, text)
            }
            None => match (host.as_str(), slot.as_str()) {
                ("play.rust-lang.org", "q:gist") => is_hex(text, &[32]),
                // Names a badge of a public repository. Only the badge service gets the value.
                ("codecov.io", "q:token") => {
                    path.ends_with(&["badge.svg"])
                        && text.len() == 10
                        && text.bytes().all(|byte| byte.is_ascii_alphanumeric())
                }
                _ => false,
            },
        };
        !routed
            && (is_random(text)
                || ends_in_a_tag(text)
                || slot.starts_with('q') && is_a_record(text) && is_unknown(text))
    })
}

/// Whether the query value `text` may be the number of a record.
fn is_a_record(text: &str) -> bool {
    // An address inside an address is written with two layers of `%`, whose digits say nothing.
    let text = decoded(text);
    is_identifier(&text) && !names_a_version(&text)
}

/// Whether `text` is a name and a version, such as `webview2-1.0.2478.35`.
fn names_a_version(text: &str) -> bool {
    text.rsplit_once('-').is_some_and(|(name, version)| {
        name.starts_with(|character: char| character.is_ascii_alphabetic())
            && !is_identifier(name)
            && version.matches('.').count() >= 2
            && version.bytes().filter(u8::is_ascii_digit).count() <= 8
            && version
                .split('.')
                .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
    })
}

/// Whether `text`, after the path segments `before`, is a name the service at `host` gave out.
fn is_issued(host: &str, before: &[&str], text: &str) -> bool {
    match (host, before) {
        ("raw.githubusercontent.com", [_, _]) => is_sha(text),
        ("gist.github.com" | "gist.githubusercontent.com", [_]) => is_hex(text, &[20, 32]),
        ("gist.github.com", [_, _]) | ("gist.githubusercontent.com", [_, _, "raw"]) => is_sha(text),
        ("github.com", ["user-attachments", "assets"]) => is_uuid(text),
        ("user-images.githubusercontent.com", [_]) => text
            .split_once('-')
            .is_some_and(|(number, name)| is_number(number) && is_uuid(without_ending(name))),
        ("cloud.githubusercontent.com", ["assets", _, _]) => is_uuid(without_ending(text)),
        ("gravatar.com" | "www.gravatar.com" | "secure.gravatar.com", ["avatar"]) => {
            is_hex(text, &[32, 64])
        }
        ("source.chromium.org", _) => text
            .split_once(";drc=")
            .is_some_and(|(name, commit)| is_sha(commit) && !is_random(name)),
        // The colour of a badge, and the ending the service gives each article.
        ("img.shields.io", ["badge", ..]) => text
            .rsplit_once('-')
            .is_some_and(|(name, colour)| is_hex(colour, &[6]) && !is_random(name)),
        ("dev.to", [_]) => text
            .rsplit_once('-')
            .is_some_and(|(name, ending)| ending.len() == 4 && !is_random(name)),
        _ => false,
    }
}

fn is_hex(text: &str, lengths: &[usize]) -> bool {
    lengths.contains(&text.len()) && text.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn is_number(text: &str) -> bool {
    (1..=12).contains(&text.len()) && text.bytes().all(|byte| byte.is_ascii_digit())
}

/// `name` without a picture's file ending.
fn without_ending(name: &str) -> &str {
    [".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp"]
        .iter()
        .find_map(|ending| name.strip_suffix(ending))
        .unwrap_or(name)
}

fn is_sha(text: &str) -> bool {
    is_hex(text, &[40])
}

/// Whether `text` holds a run no person would write.
pub(crate) fn is_random(text: &str) -> bool {
    // Words and numbers joined by `-` and `_` are left out of a mixed run: a title in an address is
    // many short changes as well.
    has_random_run(text)
        || mixed_runs(text).any(|run| {
            let rest: String = run
                .split(|character: char| !character.is_ascii_alphanumeric())
                .filter(|piece| !is_words(piece))
                .collect();
            rest.len() >= MIN_MIXED
        })
}

/// Whether `text` may be a key to the page it names. A key can look like words by chance, and a
/// page taken for public is not remembered, so words are no excuse here.
pub(crate) fn may_be_key(text: &str) -> bool {
    has_random_run(text) || mixed_runs(text).next().is_some()
}

fn has_random_run(text: &str) -> bool {
    text.split(|character: char| !character.is_ascii_alphanumeric())
        .any(is_random_run)
        || holds_uuid(text)
}

/// The long scrambled runs of `text`, read with the `-` and `_` that URL-safe base64 has as letters.
fn mixed_runs(text: &str) -> impl Iterator<Item = &str> {
    text.split(|character: char| {
        !(character.is_ascii_alphanumeric() || "-_+/=".contains(character))
    })
    .filter(|run| run.len() >= MIN_HEX && three_classes(run) && is_scrambled(run))
}

/// Whether `piece` is words and numbers run together, such as `ChaCha20Poly1305`: a capital and
/// the small letters after it are one word.
fn is_words(piece: &str) -> bool {
    let bytes = piece.as_bytes();
    let changes = bytes
        .windows(2)
        .filter(|pair| {
            kind(pair[0]) != kind(pair[1])
                && !(pair[0].is_ascii_uppercase() && pair[1].is_ascii_lowercase())
        })
        .count();
    (changes + 1) * WORD_LENGTH <= bytes.len()
}

fn is_random_run(run: &str) -> bool {
    let digits = run.bytes().filter(u8::is_ascii_digit).count();
    let hex = run.len() >= MIN_HEX && run.bytes().all(|byte| byte.is_ascii_hexdigit());
    if hex {
        return true;
    }
    run.len() >= MIN_MIXED
        && ((digits > 0 && digits < run.len() && is_scrambled(run))
            || run.len() >= 32 && is_scrambled(run))
}

fn three_classes(run: &str) -> bool {
    run.bytes().any(|byte| byte.is_ascii_lowercase())
        && run.bytes().any(|byte| byte.is_ascii_uppercase())
        && run.bytes().any(|byte| byte.is_ascii_digit())
}

/// Random text changes between small letters, capitals and digits all the time, and seldom
/// repeats a character. Words, even run together, do neither.
fn is_scrambled(run: &str) -> bool {
    let bytes = run.as_bytes();
    let switches = bytes
        .windows(2)
        .filter(|pair| kind(pair[0]) != kind(pair[1]))
        .count();
    switches * 3 >= run.len() && entropy(bytes) >= 3.4
}

fn kind(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => 0,
        b'A'..=b'Z' => 1,
        b'a'..=b'z' => 2,
        _ => 3,
    }
}

fn entropy(bytes: &[u8]) -> f64 {
    let mut counts = HashMap::new();
    for byte in bytes {
        *counts.entry(byte).or_insert(0usize) += 1;
    }
    let total = bytes.len() as f64;
    counts
        .values()
        .map(|&count| {
            let share = count as f64 / total;
            -share * share.log2()
        })
        .sum()
}

fn holds_uuid(text: &str) -> bool {
    text.as_bytes().windows(36).any(is_uuid_bytes)
}

fn is_uuid(text: &str) -> bool {
    text.len() == 36 && is_uuid_bytes(text.as_bytes())
}

fn is_uuid_bytes(bytes: &[u8]) -> bool {
    bytes.iter().enumerate().all(|(index, byte)| {
        if matches!(index, 8 | 13 | 18 | 23) {
            *byte == b'-'
        } else {
            byte.is_ascii_hexdigit()
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words_versions_dates_and_slugs_are_not_random() {
        for text in [
            "how-to-configure-server-side-rendering-in-version-15",
            "2026-12-25-release-notes",
            "x86_64-unknown-linux-gnu",
            "HttpClientFactoryServiceCollectionExtensions",
            "v18.2.0-rc.1",
            "python3.12",
            "internationalization",
            "4815162342",
            "TypeScript-2-1-literal-type-widening",
            "NCC_Group_RustCrypto_AESGCM_ChaCha20Poly1305_Review_2020-02-12_v1.0.pdf",
            "Writing-a-Pretty_002dPrinter.html",
            "sampl3Name/mac-notification-sys",
        ] {
            assert!(!is_random(text), "{text}");
        }
    }

    #[test]
    fn a_plain_name_is_not_taken_for_one_with_a_random_ending() {
        for address in [
            "https://docs.example/windows-11-24h2",
            "https://docs.example/video-1080p",
            "https://docs.example/iso-8859-1",
            "https://docs.example/migrate-to-node-v22",
            "https://docs.example/encodings/utf-16le",
            "https://tracker.example/browse/ticket-4821",
            "https://docs.example/release-2026?q=what-is-a11y",
        ] {
            let read = crate::browser_leak_address::Outgoing::read(address).expect(address);
            assert!(
                !has_random_part(&read.site, &read.parts, |_| false),
                "{address}"
            );
        }
    }

    #[test]
    fn keys_hashes_and_encoded_text_are_random() {
        for text in [
            "c2FtcGxlIHRleHQgZnJvbSBhIHBhZ2U",
            "3f2b8c1e-9a4d-4f6b-8e21-7c5d9a0b1e2f",
            "9f86d081884c7d659a2feaa0c55ad015",
            "k3J9xQ2mV7pL4wZ8tR1n",
            "aB3-dE5_gH7-jK9_mN2-pQ4_sT6",
            // The same with words put between the pieces.
            "aB3dE5-report-gH7jK9-notes-mN2pQ4sT6u",
            "dGhlIHF1aWNr-IGJyb3duIGZv_eCBqdW1w",
        ] {
            assert!(is_random(text), "{text}");
        }
    }

    #[test]
    fn a_published_commit_and_a_document_name_are_left_alone() {
        let sha = "2fd4e1c67a2d28fced849ee1bb76e7391b93eb12";
        let part = |slot: &str, text: &str| (slot.to_owned(), text.to_owned());
        let commit = [part("p0", "commit"), part("p1", sha)];
        assert!(!has_random_part("github.com", &commit, |_| false));
        assert!(has_random_part("unknown.example", &commit, |_| false));
        assert!(has_random_part(
            "github.com",
            &[part("p0", "x"), part("p1", sha)],
            |_| false
        ));
        let document = [part("p0", "d"), part("p1", "k3J9xQ2mV7pL4wZ8tR1nB6")];
        assert!(!has_random_part("google.com", &document, |_| false));
    }

    #[test]
    fn only_a_services_own_name_in_its_own_place_is_left_alone() {
        const MD5: &str = "9f86d081884c7d659a2feaa0c55ad015";
        const SHA: &str = "2fd4e1c67a2d28fced849ee1bb76e7391b93eb12";
        const UUID: &str = "3f2b8c1e-9a4d-4f6b-8e21-7c5d9a0b1e2f";
        let random = |address: &str| {
            let read = crate::browser_leak_address::Outgoing::read(address).expect(address);
            has_random_part(&read.site, &read.parts, |_| false)
        };
        for address in [
            format!("https://raw.githubusercontent.com/acme/app/{SHA}/logo.svg"),
            format!("https://gist.github.com/dana/{MD5}"),
            format!("https://gist.github.com/dana/{MD5}/{SHA}"),
            format!("https://gist.githubusercontent.com/dana/{MD5}/raw/{SHA}/a.txt"),
            format!("https://github.com/user-attachments/assets/{UUID}"),
            format!("https://user-images.githubusercontent.com/19/189022-{UUID}.png"),
            format!("https://cloud.githubusercontent.com/assets/52/194/{UUID}.png"),
            format!("https://gravatar.com/avatar/{MD5}?s=70"),
            format!("https://play.rust-lang.org/?edition=2021&gist={MD5}"),
            format!("https://source.chromium.org/a/+/main:b/c.json5;drc={SHA}"),
            "https://img.shields.io/badge/build-passing-4c1d95".into(),
            "https://img.shields.io/badge/github-dana/parser-4c1d95?logo=github".into(),
            "https://dev.to/dana/how-to-write-a-parser-4f1b".into(),
            "https://docs.google.com/spreadsheets/d/e/2PACX-1vSK7Li2nS-Bur9arAYF9IfT37MP/pub"
                .into(),
        ] {
            assert!(!random(&address), "{address}");
        }
        for address in [
            // Another host, another place, another shape, or a second random part.
            format!("https://raw.example.test/acme/app/{SHA}/logo.svg"),
            format!("https://raw.githubusercontent.com/acme/app/main/{SHA}"),
            format!("https://gist.github.com.example.test/dana/{MD5}"),
            format!("https://gist.github.com/dana/{MD5}00"),
            format!("https://gist.github.com/dana/{MD5}?d={MD5}"),
            format!("https://github.com/{MD5}/assets/{UUID}"),
            format!("https://user-images.githubusercontent.com/19/{UUID}.png"),
            format!("https://gravatar.com/avatar/{MD5}?d={MD5}"),
            format!("https://play.rust-lang.org/?code={MD5}"),
            format!("https://{MD5}.play.rust-lang.org/?gist={MD5}"),
            format!("https://source.chromium.org/a/+/{MD5};drc={SHA}"),
            format!("https://docs.google.com/forms/d/e/x/formResponse?entry.1={MD5}"),
            format!("https://img.shields.io/badge/{MD5}-4c1d95"),
            "https://img.shields.io/badge/a-4c1d95?note=ticket-page-4f1b".into(),
            "https://img.shields.io.example.test/badge/a-4c1d95".into(),
            "https://dev.to/dana/a-page/ticket-page-4f1b".into(),
            "https://dev.to/dana/a-page?note=ticket-page-4f1b".into(),
            "https://collect.example/collect?note=ticket-page-4f1b".into(),
            "https://collect.example/collect/ticket-page-4f1b/start".into(),
            "https://collect.example/hash#ticket-page-4f1b".into(),
            "https://ticket-page-4f1b.collect.example/".into(),
        ] {
            assert!(random(&address), "{address}");
        }
    }
}
