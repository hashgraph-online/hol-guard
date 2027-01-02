//! Conservative static recognition of the scanner's existing synthetic test
//! value vocabulary. No secret contents are exported and no code is executed.
use std::collections::HashSet;
const STAND_IN_WORDS: &[&str] = &[
    "bogus",
    "dummy",
    "example",
    "fake",
    "fixture",
    "invalid",
    "mock",
    "placeholder",
    "sample",
    "sentinel",
    "stub",
    "synthetic",
    "test",
    "testing",
    "tests",
];
const STAND_IN_VALUES: &[&str] = &["swordfish"];
const ROLE_WORDS: &[&str] = &[
    "access",
    "api",
    "app",
    "auth",
    "bearer",
    "bot",
    "cli",
    "client",
    "credential",
    "env",
    "installation",
    "key",
    "oauth",
    "operator",
    "password",
    "refresh",
    "registry",
    "relay",
    "secret",
    "server",
    "service",
    "session",
    "tok",
    "token",
    "user",
    "value",
    "webhook",
    "whsec",
];
const STATE_WORDS: &[&str] = &[
    "anything", "bad", "current", "expired", "explicit", "first", "good", "legacy", "long", "new",
    "next", "old", "other", "previous", "rotated", "second", "shared", "short", "stale", "valid",
    "wrong",
];
const KNOWN_WORDS: &[&str] = &[
    "a",
    "access",
    "an",
    "anything",
    "api",
    "app",
    "at",
    "auth",
    "bad",
    "be",
    "bearer",
    "bogus",
    "bot",
    "character",
    "characters",
    "cli",
    "client",
    "credential",
    "current",
    "dummy",
    "env",
    "escape",
    "example",
    "expired",
    "explicit",
    "fake",
    "first",
    "fixture",
    "for",
    "from",
    "good",
    "in",
    "installation",
    "invalid",
    "is",
    "key",
    "leak",
    "legacy",
    "long",
    "mock",
    "must",
    "never",
    "new",
    "next",
    "not",
    "oauth",
    "of",
    "old",
    "only",
    "operator",
    "other",
    "password",
    "placeholder",
    "previous",
    "refresh",
    "registry",
    "relay",
    "rotated",
    "sample",
    "second",
    "secret",
    "sent",
    "sentinel",
    "server",
    "service",
    "session",
    "shared",
    "short",
    "stale",
    "stub",
    "synthetic",
    "test",
    "testing",
    "tests",
    "that",
    "the",
    "this",
    "to",
    "tok",
    "token",
    "user",
    "valid",
    "value",
    "webhook",
    "whsec",
    "wrong",
];
const LIVE_WORDS: &[&str] = &[
    "admin",
    "live",
    "master",
    "prod",
    "production",
    "real",
    "root",
    "staging",
];
fn ascii_word(word: &str) -> bool {
    !word.is_empty()
        && word.len() <= 12
        && (word.bytes().all(|b| b.is_ascii_lowercase())
            || word.bytes().all(|b| b.is_ascii_uppercase()))
}
fn readable(word: &str) -> bool {
    if word.is_empty() || !word.bytes().all(|b| b.is_ascii_lowercase()) {
        return false;
    }
    if word.len() <= 3 {
        return true;
    }
    let bytes = word.as_bytes();
    bytes.iter().any(|b| b"aeiouy".contains(b))
        && !bytes.windows(4).any(|w| {
            w.iter().all(|b| b"bcdfghjklmnpqrstvwxz".contains(b))
                || w.iter().all(|b| b"aeiou".contains(b))
        })
        && !bytes
            .iter()
            .enumerate()
            .any(|(i, b)| *b == b'q' && bytes.get(i + 1) != Some(&b'u'))
}
pub fn is_readable_payload(value: &str) -> bool {
    value
        .split(['-', '_'])
        .all(|word| ascii_word(word) && readable(&word.to_ascii_lowercase()))
}
fn boundary(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, 'İ' | 'ı' | 'ſ' | 'K')
}
fn replace_phrases(value: &str) -> String {
    let cs: Vec<char> = value.chars().collect();
    let mut i = 0;
    let mut out = String::new();
    const PHRASES: &[&str] = &[
        "made-up",
        "made_up",
        "not-a-real",
        "not-a_real",
        "not_a-real",
        "not_a_real",
        "not-real",
        "not_real",
        "e2e",
        "abc123",
    ];
    while i < cs.len() {
        let mut replaced = false;
        if i == 0 || !boundary(cs[i - 1]) {
            for phrase in PHRASES {
                let end = i + phrase.len();
                if end <= cs.len()
                    && (end == cs.len() || !boundary(cs[end]))
                    && cs[i..end]
                        .iter()
                        .copied()
                        .zip(phrase.chars())
                        .all(|(a, b)| a.eq_ignore_ascii_case(&b))
                {
                    out.push_str("fake");
                    i = end;
                    replaced = true;
                    break;
                }
            }
        }
        if !replaced {
            out.push(cs[i]);
            i += 1;
        }
    }
    out
}
pub fn is_self_described_test_value(value: &str) -> bool {
    let lower = value.to_lowercase();
    if STATE_WORDS.contains(&lower.as_str()) || STAND_IN_VALUES.contains(&lower.as_str()) {
        return true;
    }
    if value.chars().count() > 48 || value.bytes().filter(u8::is_ascii_digit).count() > 6 {
        return false;
    }
    let mapped = replace_phrases(value.trim_end_matches('!'));
    let parts: Vec<&str> = mapped
        .split(['-', '_', '.', ':'])
        .filter(|p| !p.is_empty())
        .collect();
    if !(2..=7).contains(&parts.len()) {
        return false;
    }
    let mut words = HashSet::new();
    let mut unlisted = Vec::new();
    let mut suffixed = false;
    for part in parts {
        if part.len() <= 6 && part.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let n = part.bytes().take_while(|b| b.is_ascii_alphabetic()).count();
        let (word, suffix) = part.split_at(n);
        if !ascii_word(word) || suffix.len() > 3 || !suffix.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        let lowered = word.to_ascii_lowercase();
        suffixed |= !suffix.is_empty();
        if !KNOWN_WORDS.contains(&lowered.as_str()) {
            unlisted.push(word);
        }
        words.insert(lowered);
    }
    if words.iter().any(|word| LIVE_WORDS.contains(&word.as_str())) {
        return false;
    }
    if words
        .iter()
        .any(|word| STAND_IN_WORDS.contains(&word.as_str()))
    {
        if unlisted
            .iter()
            .filter(|word| !word.bytes().any(|b| b"aeiouy".contains(&b)))
            .count()
            > 1
            || unlisted.iter().map(|word| word.len()).sum::<usize>() > 8
        {
            return false;
        }
        return unlisted.iter().all(|word| readable(word));
    }
    unlisted.is_empty()
        && !suffixed
        && words.len() >= 2
        && words.iter().any(|word| ROLE_WORDS.contains(&word.as_str()))
}
#[test]
fn no_new_test_exemptions_for_mixed_forms() {
    assert!(!is_self_described_test_value("synthetic-Example"));
    assert!(!is_self_described_test_value("fixture-ABC123x"));
    assert!(!is_readable_payload("mixedCase"));
}
