//! Whether a part of an address looks like random or hidden text (B3).
//!
//! A docs page known by heart has words, versions and dates in it. A key, a session value or text
//! that was encoded some other way does not. On a site the session has not used, Guard cannot tell
//! which of those it is, so only the shape is judged here.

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

/// Whether one of `parts`, as [`crate::browser_leak_address::Outgoing`] lists them, is random.
pub(crate) fn has_random_part(site: &str, parts: &[(String, String)]) -> bool {
    let mut previous = "";
    for (slot, text) in parts {
        let routed = slot.starts_with('p')
            && ((CODE_HOSTS.contains(&site) && COMMIT_ROUTES.contains(&previous) && is_sha(text))
                || (site == DOCUMENT_SITE && DOCUMENT_ROUTES.contains(&previous)));
        if !routed && is_random(text) {
            return true;
        }
        previous = text;
    }
    false
}

fn is_sha(text: &str) -> bool {
    text.len() == 40 && text.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Whether `text` holds a run no person would write.
pub(crate) fn is_random(text: &str) -> bool {
    if text
        .split(|character: char| !character.is_ascii_alphanumeric())
        .any(is_random_run)
        || holds_uuid(text)
    {
        return true;
    }
    // URL-safe base64 uses `-` and `_` as letters, so the whole run is read too.
    text.split(|character: char| {
        !(character.is_ascii_alphanumeric() || "-_+/=".contains(character))
    })
    .any(|run| run.len() >= MIN_HEX && three_classes(run) && is_scrambled(run))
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
    let class = |byte: u8| match byte {
        b'0'..=b'9' => 0,
        b'A'..=b'Z' => 1,
        b'a'..=b'z' => 2,
        _ => 3,
    };
    let bytes = run.as_bytes();
    let switches = bytes
        .windows(2)
        .filter(|pair| class(pair[0]) != class(pair[1]))
        .count();
    switches * 3 >= run.len() && entropy(bytes) >= 3.4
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
    text.as_bytes().windows(36).any(|window| {
        window.iter().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                *byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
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
        ] {
            assert!(!is_random(text), "{text}");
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
        ] {
            assert!(is_random(text), "{text}");
        }
    }

    #[test]
    fn a_published_commit_and_a_document_name_are_left_alone() {
        let sha = "2fd4e1c67a2d28fced849ee1bb76e7391b93eb12";
        let part = |slot: &str, text: &str| (slot.to_owned(), text.to_owned());
        let commit = [part("p0", "commit"), part("p1", sha)];
        assert!(!has_random_part("github.com", &commit));
        assert!(has_random_part("unknown.example", &commit));
        assert!(has_random_part(
            "github.com",
            &[part("p0", "x"), part("p1", sha)]
        ));
        let document = [part("p0", "d"), part("p1", "k3J9xQ2mV7pL4wZ8tR1nB6")];
        assert!(!has_random_part("google.com", &document));
    }
}
