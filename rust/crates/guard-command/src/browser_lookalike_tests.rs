use super::*;

#[test]
fn digit_and_homoglyph_names_look_like_a_known_site() {
    assert_eq!(bundled_lookalike("paypa1.com"), Some("paypal.com"));
    assert_eq!(bundled_lookalike("www.g00gle.com"), Some("google.com"));
    assert_eq!(bundled_lookalike("rnicrosoft.com"), Some("microsoft.com"));
    // Cyrillic "а" in place of the Latin letter, sent as punycode.
    let cyrillic = idna::domain_to_ascii("\u{0430}mazon.com").unwrap();
    assert_eq!(bundled_lookalike(&cyrillic), Some("amazon.com"));
}

#[test]
fn one_typo_in_a_long_name_looks_like_a_known_site() {
    assert_eq!(bundled_lookalike("githbu.com"), Some("github.com"));
    assert_eq!(bundled_lookalike("gooogle.com"), Some("google.com"));
    assert_eq!(bundled_lookalike("faceboak.com"), Some("facebook.com"));
}

#[test]
fn a_known_name_in_front_of_another_owner_looks_like_it() {
    assert_eq!(
        bundled_lookalike("paypal.com.account-check.test"),
        Some("paypal.com")
    );
}

#[test]
fn the_known_site_and_ordinary_neighbours_do_not_look_alike() {
    for host in [
        "paypal.com",
        "www.paypal.com",
        "accounts.google.com",
        "github.io",
        "stack.com",
        "strike.com",
        "docket.com",
        "example.test",
        "127.0.0.1",
        "localhost",
    ] {
        assert_eq!(bundled_lookalike(host), None, "{host}");
    }
}

#[test]
fn a_granted_site_compares_by_owner() {
    assert!(looks_like("examp1e.test", "example.test"));
    assert!(looks_like("example.test.other.test", "example.test"));
    assert!(!looks_like("docs.example.test", "example.test"));
    assert!(!looks_like("unrelated.test", "example.test"));
}

#[test]
fn a_label_mixing_scripts_is_flagged() {
    let mixed = idna::domain_to_ascii("p\u{0430}ypal.example").unwrap();
    assert!(mixed_script(&mixed));
    assert!(lookalike_risk(&mixed));
    let cyrillic_only =
        idna::domain_to_ascii("\u{043f}\u{0440}\u{0438}\u{043c}\u{0435}\u{0440}.example").unwrap();
    assert!(!mixed_script(&cyrillic_only));
    assert!(!mixed_script("m\u{00fc}nchen.example"));
    assert!(!lookalike_risk("shop.example.test"));
}

#[test]
fn single_edits_are_classified() {
    assert_eq!(one_edit("abcd", "abdc"), Some(Edit::Swap));
    assert_eq!(one_edit("abcd", "abxd"), Some(Edit::Substitution));
    assert_eq!(one_edit("abcd", "abd"), Some(Edit::InsertOrDelete));
    assert_eq!(one_edit("abcd", "abcd"), None);
    assert_eq!(one_edit("abcd", "badc"), None);
}

/// The known name counts only at a label boundary, however many labels come before it, and a
/// known host's own subdomain is folded into its owner.
#[test]
fn a_known_name_ahead_of_another_owner_matches_at_label_boundaries() {
    assert!(looks_like("paypal.com.signin.test", "paypal.com"));
    assert!(looks_like("www.paypal.com.signin.test", "paypal.com"));
    assert!(looks_like(
        "bank.example.test.other.test",
        "www.bank.example.test"
    ));
    assert!(!looks_like("notpaypal.com.signin.test", "paypal.com"));
    assert!(!looks_like("paypal.example.test", "paypal.com"));
}

#[test]
fn sign_in_details_do_not_hide_a_look_alike_host() {
    let empty = serde_json::Map::new();
    assert!(destination_lookalike_risk(
        "https://paypal.com@paypa1.com/login",
        &empty
    ));
    assert!(destination_lookalike_risk(
        "view-source:https://shop.example.test@paypa1.com/",
        &empty
    ));
    assert!(!destination_lookalike_risk(
        "https://paypa1.com@shop.example.test/",
        &empty
    ));
    assert_eq!(
        crate::browser_card_site::origin_host("https://user@shop.example.test:8443/a").as_deref(),
        Some("shop.example.test")
    );
    // A backslash ends the host part as a slash does, so what follows it is the path.
    assert!(destination_lookalike_risk(
        r"https://paypa1.com\@shop.example.test/",
        &empty
    ));
    assert_eq!(
        crate::browser_card_site::origin_host(r"https://paypa1.com\@shop.example.test/").as_deref(),
        Some("paypa1.com")
    );
    // Tabs and line breaks are dropped by the browser, so they cannot split a look-alike name.
    assert!(destination_lookalike_risk(
        "https://pay\tpa1.com/login",
        &empty
    ));
    assert_eq!(
        crate::browser_card_site::origin_host("https://pay\npa1.com/").as_deref(),
        Some("paypa1.com")
    );
    // Browsers read the host after any run of slashes, either way round, behind a web scheme.
    for address in [
        "https:/paypa1.com/login",
        r"https:\\paypa1.com/login",
        "https:paypa1.com/login",
        "HTTPS:///paypa1.com/login",
        "view-source:https:/paypa1.com/",
        "https://paypa%31.com/login",
        "https://%70%61%79%70%61%31.com/",
    ] {
        assert_eq!(
            crate::browser_card_site::origin_host(address).as_deref(),
            Some("paypa1.com"),
            "{address}"
        );
        assert!(destination_lookalike_risk(address, &empty), "{address}");
    }
    assert_eq!(
        crate::browser_card_site::origin_host("shop.example.test:8443/a").as_deref(),
        Some("shop.example.test")
    );
}
