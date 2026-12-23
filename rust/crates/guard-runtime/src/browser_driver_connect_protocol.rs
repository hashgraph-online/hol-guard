//! Whether a connected driver's browser runs behind Guard's protocol relay,
//! for the Browser area's "Protocol protection" line (BPN-T055).
//!
//! The answer is read from the AI tool's settings: the entry starts through
//! Guard's MCP relay, it starts exactly what Guard connects, its environment
//! does not turn protection off, and Google Chrome is installed. It says what
//! the next start does. A browser that fails to start later is reported by
//! the relay when it happens and does not change this answer.

use std::collections::BTreeMap;

use serde_json::{json, Map, Value};

use super::{harness_label, Environment};
use crate::mcp_relay_browser_managed::{
    endpoint_arg, managed_from, started_driver, turned_off, BROWSER_RELAY_ENV,
};
use crate::policy_enforcement::{relayed_launch, Relayed};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Protection {
    /// Guard starts the driver's browser behind the relay.
    Started,
    /// The driver attaches to a named browser through the relay.
    Attached,
    Off(Off),
    NotAvailable(NotAvailable),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Off {
    /// The AI tool starts the driver without Guard's MCP relay.
    StartsDirectly,
    /// The entry's environment turns it off.
    BySwitch,
    /// The entry starts another version, or adds options of its own.
    OtherLaunch,
    ChromeMissing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NotAvailable {
    /// Guard has no MCP relay for this AI tool.
    Tool,
    /// Firefox and WebKit do not speak the protocol the relay reads.
    Browser,
}

/// The command line that starts an entry's server: the one Guard's own relay
/// wraps when the entry is one, the entry's own otherwise.
pub(super) fn launch(entry: &Map<String, Value>) -> Option<(String, Vec<String>)> {
    let (command, args) = own_launch(entry)?;
    Some(match relayed_launch(&command, &args) {
        Relayed::Launch(relay) => (relay.command, relay.args),
        Relayed::Not | Relayed::Unreadable => (command, args),
    })
}

fn own_launch(entry: &Map<String, Value>) -> Option<(String, Vec<String>)> {
    let command = entry.get("command").and_then(Value::as_str)?;
    let args = entry
        .get("args")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect();
    Some((command.to_owned(), args))
}

/// What a driver gets once `entry` is read as well as the entries before it.
pub(super) fn joined(
    known: Option<Protection>,
    harness: &str,
    entry: &Map<String, Value>,
) -> Option<Protection> {
    match (known, of_entry(harness, entry)) {
        (Some(known), Some(read)) => Some(known.and(read)),
        (known, read) => known.or(read),
    }
}

/// What one entry that runs a driver gets, before looking for Chrome.
fn of_entry(harness: &str, entry: &Map<String, Value>) -> Option<Protection> {
    let (command, args) = own_launch(entry)?;
    let relayed = match relayed_launch(&command, &args) {
        Relayed::Launch(relay) => Some(relay),
        Relayed::Not | Relayed::Unreadable => None,
    };
    let (command, args) = match &relayed {
        Some(relay) => (relay.command.as_str(), relay.args.as_slice()),
        None => (command.as_str(), args.as_slice()),
    };
    if other_browser(args) {
        return Some(Protection::NotAvailable(NotAvailable::Browser));
    }
    if !crate::browser_relay_cli::HARNESSES.contains(&harness) {
        return Some(Protection::NotAvailable(NotAvailable::Tool));
    }
    if relayed.is_none() {
        return Some(Protection::Off(Off::StartsDirectly));
    }
    let switch = entry
        .get("env")
        .and_then(|env| env.get(BROWSER_RELAY_ENV))
        .and_then(Value::as_str);
    if turned_off(switch) {
        return Some(Protection::Off(Off::BySwitch));
    }
    if started_driver(command, args).is_some() {
        return Some(Protection::Started);
    }
    Some(match endpoint_arg(args) {
        Ok(Some(_)) if managed_from(switch) => Protection::Attached,
        _ => Protection::Off(Off::OtherLaunch),
    })
}

/// Whether the arguments pick a browser the relay cannot read.
fn other_browser(args: &[String]) -> bool {
    let named = |value: &str| matches!(value, "firefox" | "webkit");
    args.iter()
        .any(|arg| arg.strip_prefix("--browser=").is_some_and(named))
        || args
            .windows(2)
            .any(|pair| pair[0] == "--browser" && named(&pair[1]))
}

/// Whether Chrome is where its own installers put it for this person.
pub(crate) fn chrome_installed(environment: &Environment) -> bool {
    let mut variables: BTreeMap<String, String> = std::env::vars_os()
        .filter_map(|(name, value)| Some((name.into_string().ok()?, value.into_string().ok()?)))
        .collect();
    variables.insert(
        "HOME".to_owned(),
        environment.home.to_string_lossy().into_owned(),
    );
    crate::mcp_relay_started_browser::installed_chrome(&variables).is_some()
}

impl Protection {
    /// Two entries for one driver are protected only when both are.
    fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::Off(_) | Self::NotAvailable(_), _) => self,
            (_, Self::Off(_) | Self::NotAvailable(_)) => other,
            (Self::Started, _) | (_, Self::Started) => Self::Started,
            (Self::Attached, Self::Attached) => Self::Attached,
        }
    }

    /// The answer once it is known whether Chrome is installed. Only a
    /// browser Guard starts needs it.
    pub(crate) fn given_chrome(self, installed: bool) -> Self {
        if self == Self::Started && !installed {
            return Self::Off(Off::ChromeMissing);
        }
        self
    }

    pub(crate) fn to_json(self, harness: &str) -> Value {
        let state = match self {
            Self::Started | Self::Attached => "on",
            Self::Off(_) => "off",
            Self::NotAvailable(_) => "not_available",
        };
        let mut row = json!({"state": state, "reason": self.reason(harness)});
        if self == Self::NotAvailable(NotAvailable::Browser) {
            row["missing_for"] = json!("browser");
        }
        row
    }

    fn reason(self, harness: &str) -> String {
        let tool = harness_label(harness).unwrap_or("The AI tool");
        match self {
            Self::Started => {
                "Guard starts this driver's browser and checks every command sent to it.".to_owned()
            }
            Self::Attached => {
                "Guard checks every command this driver sends to the browser it attaches to."
                    .to_owned()
            }
            Self::Off(Off::StartsDirectly) => format!(
                "{tool} starts this driver without Guard in between. Run \
                 `hol-guard install {harness}`, then restart {tool}. Until then Guard checks \
                 the tool calls only."
            ),
            Self::Off(Off::BySwitch) => format!(
                "Turned off by {BROWSER_RELAY_ENV}=off in this entry. Guard checks the tool \
                 calls only."
            ),
            Self::Off(Off::OtherLaunch) => "This entry does not start the exact version and \
                options Guard connects, so the driver starts its own browser. Guard checks the \
                tool calls only."
                .to_owned(),
            Self::Off(Off::ChromeMissing) => "Google Chrome is not installed where Guard looks \
                for it, so the driver starts its own browser. Guard checks the tool calls only."
                .to_owned(),
            Self::NotAvailable(NotAvailable::Tool) => format!(
                "{tool} starts this driver directly, and Guard cannot sit between them yet. \
                 Guard checks the tool calls only."
            ),
            Self::NotAvailable(NotAvailable::Browser) => "Guard cannot read what this \
                driver sends Firefox or WebKit. Guard checks the tool calls only."
                .to_owned(),
        }
    }
}

#[cfg(test)]
#[path = "browser_driver_connect_protocol_tests.rs"]
mod tests;
