//! BPN-T074: the orders an allowed call opens, and what an agent reads back.

use serde_json::json;
use zeroize::Zeroizing;

use super::*;
use crate::browser_secrets::add;
use crate::browser_secrets::tests::{FakeKeychain, SITE, VALUE};

const PLAYWRIGHT: Option<&str> = Some("@playwright/mcp");

fn message(tool: &str, text: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {"name": tool, "arguments": {"ref": "e4", "text": text}},
    })
}

fn saved(keychain: &FakeKeychain) -> tempfile::TempDir {
    let home = tempfile::tempdir().unwrap();
    add(
        home.path(),
        keychain,
        "shop-login",
        SITE,
        &Zeroizing::new(VALUE.to_owned()),
        false,
    )
    .unwrap();
    home
}

#[test]
fn an_allowed_fill_opens_one_order_and_its_answer_closes_it() {
    let keychain = FakeKeychain::default();
    let home = saved(&keychain);
    let fills = Fills::default();
    let call = message("browser_type", "{{guard:shop-login}}");
    open_in(&fills, &keychain, home.path(), PLAYWRIGHT, &call).unwrap();
    let key = crate::browser_relay_cover::call_key(&call).unwrap();
    let closed = fills.close(&key);
    assert_eq!(closed.len(), 1);
    assert_eq!(closed[0].placeholder, "{{guard:shop-login}}");
    assert_eq!(closed[0].times, 0);
    assert!(fills.close(&key).is_empty());
}

#[test]
fn a_call_that_types_no_secret_opens_nothing_and_never_reads_the_keychain() {
    let keychain = FakeKeychain {
        broken: true,
        ..FakeKeychain::default()
    };
    let home = tempfile::tempdir().unwrap();
    let fills = Fills::default();
    for (package, call) in [
        (PLAYWRIGHT, message("browser_type", "hello")),
        (
            PLAYWRIGHT,
            message("browser_navigate", "{{guard:shop-login}}"),
        ),
        (None, message("browser_type", "{{guard:shop-login}}")),
    ] {
        let params = call["params"].as_object().unwrap();
        assert!(!ready(package, params), "{call}");
        assert_eq!(
            open_in(&fills, &keychain, home.path(), package, &call),
            Ok(())
        );
        let key = crate::browser_relay_cover::call_key(&call).unwrap();
        assert!(fills.close(&key).is_empty(), "{call}");
    }
}

#[test]
fn a_value_that_cannot_be_read_refuses_the_call() {
    let keychain = FakeKeychain::default();
    let home = saved(&keychain);
    let call = message("browser_type", "{{guard:shop-login}}");
    keychain.records.borrow_mut().clear();
    let broken = FakeKeychain {
        broken: true,
        ..FakeKeychain::default()
    };
    for keychain in [&keychain, &broken] {
        assert_eq!(
            open_in(&Fills::default(), keychain, home.path(), PLAYWRIGHT, &call),
            Err(VALUE_UNREADABLE)
        );
    }
}
