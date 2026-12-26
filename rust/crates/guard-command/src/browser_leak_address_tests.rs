use super::*;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};

const TEXT: &str = "Dana Reyes renews on the 4th of May";

fn encoded32(text: &str) -> String {
    let (mut bits, mut held, mut out) = (0u32, 0, String::new());
    for byte in text.bytes() {
        bits = (bits << 8) | u32::from(byte);
        held += 8;
        while held >= 5 {
            held -= 5;
            out.push(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[(bits >> held) as usize & 31] as char);
        }
    }
    out
}

#[test]
fn every_encoding_is_undone() {
    let backwards: String = TEXT.chars().rev().collect();
    for sent in [
        STANDARD.encode(TEXT),
        URL_SAFE_NO_PAD.encode(TEXT),
        hex::encode(TEXT),
        encoded32(TEXT),
        STANDARD.encode(hex::encode(TEXT)),
        TEXT.bytes().map(|byte| format!("%{byte:02X}")).collect(),
        STANDARD.encode(&backwards),
        backwards.clone(),
    ] {
        assert!(
            readings(&sent)
                .iter()
                .any(|reading| reading.contains("Dana Reyes renews on the 4th")),
            "{sent}"
        );
    }
}

#[test]
fn an_address_is_taken_apart() {
    let read = Outgoing::read("https://part-one.log.example.com/a%20b/c?x=1&y=#tail").unwrap();
    assert_eq!(read.site, "example.com");
    let parts: Vec<(&str, &str)> = read
        .parts
        .iter()
        .map(|(slot, text)| (slot.as_str(), text.as_str()))
        .collect();
    assert_eq!(
        parts,
        [
            ("h0", "part-one"),
            ("h1", "log"),
            ("p0", "a b"),
            ("p1", "c"),
            ("q:x", "1"),
            ("q", "y"),
            ("f", "tail"),
        ]
    );
}

#[test]
fn this_computer_and_other_schemes_are_not_outgoing() {
    for address in [
        "http://localhost:3000/x",
        "http://app.localhost/x",
        "http://127.0.0.1:8080/x",
        "http://[::1]/x",
        "data:text/html,hello",
        "file:///tmp/x.html",
        "about:blank",
        "not an address",
    ] {
        assert_eq!(Outgoing::read(address), None, "{address}");
    }
    assert!(Outgoing::read("http://localhost.evil.example/x").is_some());
}

#[test]
fn addresses_are_found_in_text() {
    let text = "See [docs](https://docs.example/a_(b)) and <https://two.example/x?y=1>, \
                \"http://three.example/\". httpx is a library.";
    assert_eq!(
        addresses_in(text),
        [
            "https://docs.example/a_(b)",
            "https://two.example/x?y=1",
            "http://three.example/",
        ]
    );
}

#[test]
fn a_very_long_text_stays_bounded() {
    let text = STANDARD.encode(vec![b'%'; MAX_TEXT * 2]);
    assert!(readings(&text).len() <= MAX_READINGS);
}

#[test]
fn a_public_page_has_a_public_name_and_no_key_in_its_address() {
    for address in [
        "https://docs.example.com/guide/install",
        "http://news.example.org/2026/12/25/story?page=2",
    ] {
        assert!(is_public_page(address), "{address}");
    }
    for address in [
        "http://localhost:3000/",
        "http://192.0.2.7/admin",
        "http://[2001:db8::1]/",
        "https://wiki/",
        "https://wiki.corp/start",
        "https://printer.local/",
        "https://dana:pw@docs.example.com/",
        "https://files.example.com/s/k3Jd9sLq0ZxP7vNbT2mWcY8a",
        "https://files.example.com/s/Abc123-Def456_Ghi789-Jkl012",
        "file:///notes.txt",
        "about:blank",
    ] {
        assert!(!is_public_page(address), "{address}");
    }
}
