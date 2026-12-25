//! The network and credential screens end a name at the next non-word
//! character, the same place a Unicode `\b` would, without `\b` itself. The
//! regex crate's lazy DFA cannot evaluate a Unicode word boundary once the
//! text holds a non-ASCII byte, so every match fell back to the slow PikeVM
//! and a workspace module with one non-ASCII character in a docstring cost
//! milliseconds per pass, enough over the many passes of one hook to run out
//! the native check's deadline and hold an ordinary command for review.

use super::{python_network, CREDENTIAL_STORE, PYTHON_NETWORK};

#[test]
fn the_screens_carry_no_word_boundary_assertion() {
    for (name, pattern) in [
        ("PYTHON_NETWORK", PYTHON_NETWORK.as_str()),
        ("CREDENTIAL_STORE", CREDENTIAL_STORE.as_str()),
    ] {
        assert!(
            !pattern.contains(r"\b"),
            "{name} uses \\b, which sends non-ASCII scripts to the slow regex engine"
        );
    }
}

#[test]
fn a_network_import_ends_where_a_word_boundary_would() {
    for (code, expected) in [
        ("import socket\n", true),
        ("import socket", true),
        ("import socket.client\n", true),
        ("import os, socket\n", true),
        ("from requests import get\n", true),
        ("if x: import ssl\n", true),
        ("import ssl\u{2026}\n", true),
        ("import socketpool\n", false),
        ("from requestsx import y\n", false),
        ("import socket\u{e9}\n", false),
        ("import os\n", false),
    ] {
        assert_eq!(python_network(code), expected, "{code:?}");
    }
}

#[test]
fn a_credential_store_name_ends_where_a_word_boundary_would() {
    for (code, expected) in [
        ("open('~/.ssh/id_rsa')", true),
        ("ID_ED25519", true),
        ("\u{e9} id_rsa", true),
        ("xid_rsa", false),
        ("\u{e9}id_rsa", false),
        ("id_rsa\u{e9}", false),
        ("~/.gnupg/pubring", true),
        ("~/.gnupg", true),
        ("~/.gnupg\u{e9}", false),
        ("a.keychain-db", true),
        ("a.keychainx", false),
        ("/etc/shadow\u{2026}", true),
        ("/etc/shadow\u{e9}", false),
        ("/etc/shadowfoo", false),
        ("Default/Cookies", true),
        ("Profile 2/Login Data\n", true),
        ("Default/Cookiesx", false),
    ] {
        assert_eq!(CREDENTIAL_STORE.is_match(code), expected, "{code:?}");
    }
}

#[test]
fn a_large_non_ascii_module_is_screened_on_the_fast_engine() {
    // A docstring with non-ASCII text, repeated to the size of a large
    // library module. The PikeVM took tens of milliseconds per screen on text
    // this size; the lazy DFA takes well under one.
    let line = "    \"\"\"Return the n\u{e9}xt item \u{2192} see itertools.\"\"\"\n";
    let code = line.repeat(180_000 / line.len());
    let started = std::time::Instant::now();
    for _ in 0..20 {
        assert!(!python_network(&code));
        assert!(!CREDENTIAL_STORE.is_match(&code));
    }
    let elapsed = started.elapsed();
    // A build that counts coverage runs several times slower; the PikeVM is slower still there.
    let counted = std::env::var_os("LLVM_PROFILE_FILE").is_some();
    assert!(
        elapsed < std::time::Duration::from_secs(if counted { 10 } else { 2 }),
        "20 screens of a 180 KB non-ASCII module took {elapsed:?}"
    );
}
