//! Credentials the other screens leave one step short of their own shape.
//!
//! Each screen here closes a gap next to a screen that already exists, in a
//! place where a credential is the only plausible reading:
//!
//! - an `Authorization` header set to `Basic` and a quoted value that mixes
//!   upper case, lower case and digits, even when that value does not decode
//!   to `user:password`;
//! - a URL query credential (`?user_credentials=…`, `&access_token=…`) whose
//!   value mixes upper case, lower case and digits;
//! - a secret, token or password name assigned a call whose first argument
//!   is a hex literal (`secret = decodeHex("…")`), the way key bytes are
//!   written in code. A bare `key` or `privateKey` stays out: test vectors
//!   and documentation use those names for published sample keys;
//! - a secret, token or key name given a byte array literal of sixteen or
//!   more hex bytes, at least ten of them distinct;
//! - a `…KEY`, `…SECRET`, `…TOKEN` or `…PASSWORD` environment assignment of
//!   padded base64 that mixes upper case, lower case and digits and decodes
//!   to bytes rather than text.
//!
//! Placeholders, references, typed values and metadata names stay ordinary
//! text.

use std::collections::HashSet;
use std::sync::LazyLock;

use regex::{Captures, Regex};

use super::bare::{metadata_name, typed_value};
use super::value::{decode_base64, placeholder};

fn pattern(source: &str) -> Regex {
    Regex::new(source).expect("tail literal secret pattern compiles")
}

macro_rules! patterns {
    ($($name:ident = $source:expr;)*) => {
        $(static $name: LazyLock<Regex> = LazyLock::new(|| pattern($source));)*
    };
}

patterns! {
    BASIC_HEADER = r#"(?i:authorization)["']?\s*(?:=>|[:=,])\s*["']Basic\s+(?P<v>[A-Za-z0-9+/]{8,}={0,2})["']"#;
    QUERY_CREDENTIAL = r#"(?i:[?&](?:user_credentials|access_?token|auth_?token|api_?key|client_secret|password|passwd))=(?P<v>[A-Za-z0-9_\-]{16,})(?:[&#\s"'<>)\]]|$)"#;
    WRAPPED_HEX = r#"(?i:\b(?P<k>\w*(?:secret|token|passw(?:or)?d)(?:value|str|string|bytes|data)?)\b)\s*(?::=|=|:)\s*[\w.:]*\(\s*["'](?P<v>[0-9a-fA-F]{12,}(?: [0-9a-fA-F]{12,})*)["']"#;
    BYTE_ARRAY = r"(?i:\b(?P<k>\w*(?:secret|token|key))\b)\s*[:=]\s*[\w.\[\]]*\{(?P<v>\s*(?:0x[0-9a-fA-F]{2}\s*,\s*){15,}0x[0-9a-fA-F]{2})";
    HEX_BYTE = r"0x([0-9a-fA-F]{2})";
    ENV_BASE64 = r#"(?:^|["'\s])(?P<k>[A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD))=(?P<v>[A-Za-z0-9+/]{16,}={1,2})(?:["'\s,]|$)"#;
}

fn has(value: &str, test: fn(&u8) -> bool) -> bool {
    value.bytes().any(|byte| test(&byte))
}

fn three_classes(value: &str) -> bool {
    has(value, u8::is_ascii_uppercase)
        && has(value, u8::is_ascii_lowercase)
        && has(value, u8::is_ascii_digit)
}

fn distinct(value: &str) -> usize {
    value.bytes().collect::<HashSet<_>>().len()
}

fn mixed_value(found: &Captures) -> bool {
    let value = &found["v"];
    three_classes(value) && !placeholder(value) && !typed_value(value)
}

fn wrapped_hex(found: &Captures) -> bool {
    let value = found["v"].replace(' ', "").to_ascii_lowercase();
    !metadata_name(&found["k"])
        && distinct(&value) >= 6
        && !typed_value(&value)
        && !placeholder(&value)
}

fn byte_array(found: &Captures) -> bool {
    let bytes: HashSet<String> = HEX_BYTE
        .captures_iter(&found["v"])
        .map(|byte| byte[1].to_ascii_lowercase())
        .collect();
    !metadata_name(&found["k"]) && bytes.len() >= 10
}

fn env_base64(found: &Captures) -> bool {
    !found["k"].contains("PUBLIC") && mixed_value(found) && decode_base64(&found["v"]).is_none()
}

/// A screen: its name, the shape it matches and the check each match must pass.
type Screen = (&'static str, &'static Regex, fn(&Captures) -> bool);

/// The name of the screen that finds a credential in `text`, if any.
pub(super) fn tail_secret(text: &str) -> Option<&'static str> {
    let screens: [Screen; 5] = [
        ("basic_header", &BASIC_HEADER, mixed_value),
        ("query_credential", &QUERY_CREDENTIAL, mixed_value),
        ("wrapped_hex", &WRAPPED_HEX, wrapped_hex),
        ("byte_array", &BYTE_ARRAY, byte_array),
        ("env_base64", &ENV_BASE64, env_base64),
    ];
    screens
        .into_iter()
        .find(|(_, shape, keep)| shape.captures_iter(text).any(|found| keep(&found)))
        .map(|(name, _, _)| name)
}

/// Whether `text` writes a credential one of these screens finds.
pub(super) fn holds_tail_secret(text: &str) -> bool {
    tail_secret(text).is_some()
}

#[cfg(test)]
#[path = "literal_secret_tail_tests.rs"]
mod tests;
