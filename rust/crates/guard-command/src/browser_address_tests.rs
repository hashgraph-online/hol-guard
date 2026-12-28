use std::path::Path;

use guard_contracts::{BrowserAddressClassV1, BrowserSiteAddressFlagV1};

use super::*;

const HOME: &str = "/home/user";

fn risk(url: &str) -> bool {
    special_address_risk_in(url, Some(Path::new(HOME)))
}

#[test]
fn each_scheme_gets_its_class() {
    use BrowserAddressClassV1::*;
    for (url, class) in [
        ("https://docs.example.test/start", None),
        ("http://127.0.0.1:4173/", None),
        ("about:blank", None),
        ("ABOUT:srcdoc", None),
        ("file:///home/user/project/dist/index.html", Some(LocalFile)),
        ("FILE:///tmp/report.html", Some(LocalFile)),
        ("data:text/html,<h1>Sign in</h1>", Some(InlineData)),
        ("blob:https://shop.example.test/1f0c", Some(InlineData)),
        ("javascript:alert(1)", Some(Script)),
        (" java\tscript:void(0)", Some(Script)),
        ("chrome://settings/passwords", Some(BrowserSettings)),
        (
            "chrome-extension://abcdefghijklmnop/popup.html",
            Some(BrowserSettings),
        ),
        ("edge://settings/privacy", Some(BrowserSettings)),
        ("about:config", Some(BrowserSettings)),
        ("view-source:file:///etc/hosts", Some(LocalFile)),
        ("view-source:https://docs.example.test/", None),
        ("mailto:someone@example.test", None),
    ] {
        assert_eq!(address_class(url), class, "{url}");
    }
}

#[test]
fn direction_controls_and_sign_in_details_are_flagged() {
    use BrowserSiteAddressFlagV1::*;
    assert_eq!(
        address_flags("https://shop.example.test/\u{202E}lmth.exe"),
        vec![RightToLeftOverride]
    );
    assert_eq!(
        address_flags("https://\u{2067}example.test"),
        vec![RightToLeftOverride]
    );
    assert_eq!(
        address_flags("https://user:hunter2@shop.example.test/"),
        vec![SignInDetails]
    );
    assert_eq!(
        address_flags("https://shop.example.test@other.example.test/"),
        vec![SignInDetails]
    );
    assert!(address_flags("https://shop.example.test/a@b").is_empty());
    assert!(address_flags("https://docs.example.test/start?q=1").is_empty());
}

#[test]
fn special_addresses_a_person_must_answer() {
    for url in [
        "data:text/html,<form>Card number</form>",
        "blob:https://shop.example.test/1f0c",
        "chrome://settings/passwords",
        "about:config",
        "file:///home/user/.ssh/id_rsa",
        "file:///home/user/.aws/credentials",
        "file:///home/user/.hol-guard/guard.db",
        "file:///home/user/%2Ehol-guard/config.toml",
        "file:///home/user/.hol-guard",
        "file:///home/user/.hol-guard/browser-signed-in/sites.v1.json",
        "file:///home/user/.hol-guard/browser-profiles/session-1/Default/Cookies",
        "file:///Users/user/.hol-guard/browser-signed-in/sites.v1.json",
        "file:///C:/Users/user/.hol-guard/browser-signed-in/sites.v1.json",
        "file:///home/user/.config/.ai-plugin-scanner-guard/config.toml",
        "file:///home/user/.ai-plugin-scanner-guard/config.toml",
        "file:///home/user/.holguard/config.toml",
        "file:///home/user/%2Essh/id_rsa",
        "view-source:file:///home/user/.ssh/id_rsa",
        "https://user:hunter2@shop.example.test/",
        "https://shop.example.test/\u{202E}fdp.exe",
    ] {
        assert!(risk(url), "{url}");
    }
}

#[test]
fn ordinary_addresses_stay_routine() {
    for url in [
        "https://docs.example.test/start",
        "http://localhost:4173/",
        "about:blank",
        "file:///home/user/project/dist/index.html",
        "file:///tmp/site/index.html",
        "file:///home/user/hol-guard/docs/index.html",
        // A script address is a privileged step elsewhere, not this category.
        "javascript:void(0)",
    ] {
        assert!(!risk(url), "{url}");
    }
}

#[test]
fn the_card_address_adds_the_path_and_drops_direction_controls() {
    let origin = "https://docs.example.test";
    assert_eq!(card_address(origin, "https://docs.example.test/"), None);
    assert_eq!(card_address(origin, "https://docs.example.test"), None);
    assert_eq!(
        card_address(origin, "https://docs.example.test/guide?q=[redacted]").as_deref(),
        Some("https://docs.example.test/guide?q=[redacted]")
    );
    assert_eq!(
        card_address(origin, "https://docs.example.test/a\u{202e}fdp.exe").as_deref(),
        Some("https://docs.example.test/afdp.exe")
    );
    assert_eq!(
        card_address(origin, "https://docs.example.test/a\u{7}b"),
        None
    );
    assert_eq!(
        card_address(origin, "https://other.example.test/guide"),
        None
    );
}

#[test]
fn view_source_classifies_the_normalized_inner_address() {
    assert_eq!(
        address_class("VIEW-SOURCE:  view-source: file:///demo/preview.html"),
        Some(BrowserAddressClassV1::LocalFile),
    );
    assert_eq!(address_class("view-source: about:blank"), None);
    assert_eq!(
        address_class("view-source: view-source: https://example.test/docs"),
        None,
    );
}

#[test]
fn ordinary_local_file_authorities_keep_their_display_paths() {
    assert!(is_local_file_authority(None));
    assert!(is_local_file_authority(Some("LOCALHOST")));
    assert!(!is_local_file_authority(Some("fixture.example.test")));
    for address in [
        "file:///fixture/project/preview%20page.html",
        "file://localhost/fixture/project/preview%20page.html",
    ] {
        assert_eq!(
            local_file_path(address).as_deref(),
            Some("/fixture/project/preview page.html"),
        );
    }
}

/// A page in an operating-system folder, or a file address naming another computer, is never a
/// page the project built.
#[test]
fn system_folders_and_remote_file_hosts_need_an_answer() {
    for url in [
        "file:///proc/self/environ",
        "file:///etc/hosts",
        "file:///private/etc/hosts",
        "file:///sys/class/net",
        "file:///C:/Windows/System32/drivers/etc/hosts",
        "file://files.example.test/share/report.html",
    ] {
        assert!(risk(url), "{url}");
    }
}
