use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use crate::test_paths::absolute;

use super::*;

fn target(data: &str) -> Target<'_> {
    Target {
        data,
        guard_home: absolute("/g/./home/"),
        home: absolute("/Users/u ü"),
        workspace: absolute("/work"),
        timeout_seconds: 25,
        deadline: Instant::now() + Duration::from_secs(8),
    }
}

fn desktop(proxy: &str) -> BTreeMap<String, String> {
    BTreeMap::from([
        (DESKTOP_ENV.to_owned(), "1".to_owned()),
        (PROXY_ENV.to_owned(), proxy.to_owned()),
    ])
}

#[test]
fn the_config_is_the_one_the_bounded_hook_command_writes() {
    let config = config(
        &absolute("/A.app/Contents/MacOS/proxy"),
        &absolute("/core/lib"),
        &target("{}"),
    );
    let expected = concat!(
        r#"{"python_executable":"/A.app/Contents/MacOS/proxy","package_root":"/core/lib","#,
        r#""guard_home":"/g/home","cli_args":["guard","hook","--guard-home","/g/home","#,
        r#""--harness","codex","--home","/Users/u \u00fc","--workspace","/work"],"#,
        r#""harness":"codex","timeout_seconds":25.0,"frozen_launcher":true}"#,
    );
    // Each path as this platform writes it inside JSON.
    let expected = [
        "/A.app/Contents/MacOS/proxy",
        "/core/lib",
        "/g/home",
        "/Users/u ",
        "/work",
    ]
    .iter()
    .fold(expected.to_owned(), |text, path| {
        text.replace(path, &absolute(path).replace('\\', r"\\"))
    });
    assert_eq!(config, expected);
}

#[test]
fn only_an_absolute_proxy_the_desktop_app_named_is_used() {
    let named = absolute("/A.app/p");
    assert_eq!(proxy(&desktop(&named)), Some(named.as_str()));
    for refused in ["", "relative/p", &format!("{named}\0x")] {
        assert_eq!(proxy(&desktop(refused)), None, "{refused:?}");
    }
    let mut not_desktop = desktop(&named);
    not_desktop.insert(DESKTOP_ENV.to_owned(), "0".to_owned());
    assert_eq!(proxy(&not_desktop), None);
    assert_eq!(proxy(&BTreeMap::new()), None);
}

#[test]
fn a_proxy_that_does_not_verify_answers_nothing() {
    let missing = std::env::temp_dir().join("no-such.app/Contents/MacOS/proxy");
    let environment = desktop(missing.to_str().unwrap());
    assert_eq!(answer("/core", &target("{}"), &environment), None);
    assert_eq!(answer("/core", &target("{}"), &BTreeMap::new()), None);
}
