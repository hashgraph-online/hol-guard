//! Every headline a browser card can have is listed on the troubleshooting page (BPN-T101), and
//! the page lists no headline a card cannot have.
use std::collections::BTreeSet;

use guard_contracts::{BrowserPermissionV1, BrowserSecretKindV1, BrowserSignInFileUseV1};

use super::tests::all_verbs;
use super::*;
use crate::browser_card::{headline, verb_phrase};

const PAGE: &str = "/../../../docs/guard/browser-card-troubleshooting.md";

/// Every kind of secret. The match fails to build when a kind is added.
fn secret_kinds() -> [BrowserSecretKindV1; 4] {
    use BrowserSecretKindV1::*;
    let kinds = [Password, OneTimeCode, Payment, SignInDetails];
    for kind in kinds {
        match kind {
            Password | OneTimeCode | Payment | SignInDetails => {}
        }
    }
    kinds
}

/// Every permission. The match fails to build when one is added.
fn permissions() -> [BrowserPermissionV1; 12] {
    use BrowserPermissionV1::*;
    let all = [
        Camera,
        Microphone,
        ScreenCapture,
        Usb,
        Serial,
        Hid,
        Bluetooth,
        Location,
        Notifications,
        ClipboardRead,
        ClipboardWrite,
        Other,
    ];
    for permission in all {
        match permission {
            Camera | Microphone | ScreenCapture | Usb | Serial | Hid | Bluetooth | Location
            | Notifications | ClipboardRead | ClipboardWrite | Other => {}
        }
    }
    all
}

/// What stands between the agent's name and the site, for every headline the card builder has.
fn headlines() -> BTreeSet<String> {
    const SITE: &str = "app.example.test";
    let shown = |verb: BrowserVerbV1, phrase: &str, site: Option<&str>| {
        let line = headline("Codex", verb, phrase, site);
        let line = line.strip_prefix("Codex ").expect("the agent comes first");
        line.trim_end_matches(SITE)
            .trim_end_matches(" on ")
            .trim_end_matches(" in the browser")
            .trim_end()
            .to_owned()
    };
    let mut all = BTreeSet::new();
    for verb in all_verbs() {
        for site in [Some(SITE), None] {
            all.insert(shown(verb, verb_phrase(verb), site));
        }
    }
    let other = BrowserVerbV1::Other;
    for kind in secret_kinds() {
        all.insert(shown(other, secret_phrase(kind), Some(SITE)));
    }
    for direction in [BrowserSignInFileUseV1::Save, BrowserSignInFileUseV1::Load] {
        let phrase = crate::browser_sign_in_state::sign_in_phrase(direction);
        all.insert(shown(other, phrase, None));
    }
    for permission in permissions() {
        let phrase = crate::browser_permission::grant_phrase(&[permission]);
        all.insert(shown(other, &phrase, Some(SITE)));
    }
    all.insert(shown(
        BrowserVerbV1::CookieRead,
        crate::browser_card::COOKIES_OR_HEADERS,
        Some(SITE),
    ));
    all
}

#[test]
fn the_troubleshooting_page_lists_every_headline_and_no_other() {
    let path = format!("{}{PAGE}", env!("CARGO_MANIFEST_DIR"));
    let page = std::fs::read_to_string(path).expect("the troubleshooting page");
    let listed: Vec<String> = page
        .lines()
        .filter_map(|line| line.strip_prefix("| wants to "))
        .filter_map(|row| row.split_once(" |"))
        .map(|(phrase, _)| format!("wants to {phrase}"))
        .collect();
    let unique: BTreeSet<String> = listed.iter().cloned().collect();
    assert_eq!(listed.len(), unique.len(), "a headline is listed twice");
    let built = headlines();
    let missing: Vec<_> = built.difference(&unique).collect();
    let stale: Vec<_> = unique.difference(&built).collect();
    assert!(missing.is_empty(), "not on the page: {missing:?}");
    assert!(stale.is_empty(), "no card says this: {stale:?}");
}
