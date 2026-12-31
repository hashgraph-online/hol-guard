//! Whether the browser this relay drives has nothing of the person's in it (`clean-session`).
//!
//! Text of a public page counts as private only when a sign-in, a cookie or a file could have
//! shaped it. In a throw-away browser that Guard started, that nobody typed into, it did not.
//! The relay's own process keeps this, so no restart of the resident can turn it back on, and
//! once lost it stays lost.

use std::collections::BTreeMap;

use guard_command::browser_first_party_drivers::first_party_profile_mode;
use guard_command::browser_leak_address::has_unknown_part;
use guard_command::browser_mcp_intent::classify_operation;
use guard_contracts::{BrowserIntentV1, BrowserProfileModeV1};
use serde_json::Value;

/// The launch flags that bring nothing of the person's into the browser. Any other flag, such as
/// one for a saved state, a config file, a start script or an extension, ends the claim.
const HARMLESS_FLAGS: [&str; 11] = [
    "-y",
    "--yes",
    "--package",
    "--isolated",
    "--headless",
    "--browser",
    "--channel",
    "--viewport",
    "--viewport-size",
    "--no-sandbox",
    "--image-responses",
];
/// The driver reads the same options from its environment.
const OPTION_VARIABLES: &str = "PLAYWRIGHT_MCP_";

#[derive(Default)]
pub(super) struct CleanSession(bool);

impl CleanSession {
    pub(super) fn of_launch(arguments: &[String], environment: &BTreeMap<String, String>) -> Self {
        let harmless = arguments
            .iter()
            .filter(|argument| argument.starts_with('-'))
            .all(|argument| {
                let flag = argument
                    .split_once('=')
                    .map_or(&**argument, |(flag, _)| flag);
                HARMLESS_FLAGS.contains(&flag)
            });
        let isolated = first_party_profile_mode(arguments.iter().map(String::as_str))
            == BrowserProfileModeV1::Isolated;
        let options = environment
            .keys()
            .any(|name| name.to_ascii_uppercase().starts_with(OPTION_VARIABLES));
        Self(harmless && isolated && !options)
    }

    /// The call `message` is about to be written. Anything but opening, reading and clicking could
    /// sign the browser in or put the agent's own text on a page.
    pub(super) fn forwarding(&mut self, server: &str, message: &Value) {
        let tool = message.pointer("/params/name").and_then(Value::as_str);
        self.0 &= tool.is_some_and(|tool| match classify_operation(tool, server) {
            // A link with a random part may sign the browser in.
            Some(BrowserIntentV1::Navigation) => !message
                .pointer("/params/arguments")
                .and_then(Value::as_object)
                .is_some_and(|arguments| {
                    let mut texts = arguments.values().filter_map(Value::as_str);
                    texts.any(has_unknown_part)
                }),
            Some(BrowserIntentV1::Inspect) => true,
            Some(BrowserIntentV1::Interact) => tool == "browser_click" || tool == "click",
            _ => false,
        });
    }

    pub(super) fn holds(&self) -> bool {
        self.0
    }

    /// The person had the browser.
    pub(super) fn end(&mut self) {
        self.0 = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn launched(arguments: &[&str], variable: Option<&str>) -> CleanSession {
        let arguments: Vec<String> = arguments.iter().map(|text| (*text).to_owned()).collect();
        let environment = variable
            .map(|name| (name.to_owned(), "x".to_owned()))
            .into_iter()
            .collect();
        CleanSession::of_launch(&arguments, &environment)
    }

    #[test]
    fn only_a_throw_away_launch_with_known_flags_is_clean() {
        let package = "@playwright/mcp@1.0.0";
        assert!(launched(&["-y", package, "--isolated", "--headless"], None).holds());
        assert!(launched(&[package, "--isolated", "--browser=chrome"], Some("PATH")).holds());
        assert!(!launched(&["-y", package], None).holds());
        for flag in [
            "--storage-state=state.json",
            "--config",
            "--extension",
            "--init-script=a.js",
            "--secrets=a.env",
            "--cdp-endpoint=http://127.0.0.1:9222",
            "--user-data-dir=profile",
            "--a-new-flag",
        ] {
            assert!(
                !launched(&[package, "--isolated", flag], None).holds(),
                "{flag}"
            );
        }
        assert!(!launched(&[package, "--isolated"], Some("PLAYWRIGHT_MCP_CONFIG")).holds());
    }

    #[test]
    fn a_link_that_may_sign_the_browser_in_ends_it() {
        let open =
            |url: &str| json!({"params": {"name": "browser_navigate", "arguments": {"url": url}}});
        let mut clean = launched(&["@playwright/mcp", "--isolated"], None);
        clean.forwarding(
            "playwright",
            &open("https://docs.example/guide/start?page=2"),
        );
        assert!(clean.holds());
        let grant = ["q7Zx41LmP0v", "Rt92KbWcY8s"].concat();
        clean.forwarding(
            "playwright",
            &open(&format!("https://app.example/enter?key={grant}")),
        );
        assert!(!clean.holds());
    }

    #[test]
    fn typing_scripts_and_cookies_end_it_for_good() {
        let call = |tool: &str| json!({"params": {"name": tool, "arguments": {}}});
        let fresh = || launched(&["@playwright/mcp", "--isolated"], None);
        let mut clean = fresh();
        for tool in ["browser_navigate", "browser_snapshot", "browser_click"] {
            clean.forwarding("playwright", &call(tool));
            assert!(clean.holds(), "{tool}");
        }
        for tool in [
            "browser_type",
            "browser_press_key",
            "browser_fill_form",
            "browser_evaluate",
            "browser_file_upload",
            "browser_cookie_list",
            "browser_set_storage_state",
        ] {
            let mut clean = fresh();
            clean.forwarding("playwright", &call(tool));
            clean.forwarding("playwright", &call("browser_snapshot"));
            assert!(!clean.holds(), "{tool}");
        }
    }
}
