//! BPN-T074: a tool call that types a saved secret.
//!
//! The agent types `{{guard:<name>}}` and never sees the value. The protocol relay swaps the value
//! in on its way to the browser, and only while the page is on the site the secret is bound to
//! (`guard_browser_relay::fills`). This module holds the rules both sides read:
//!
//! - the resident decides the call from the list of saved names (`browser_secrets.rs`), never from
//!   the keychain;
//! - the relay in the call's own process reads the value once the call is allowed.
//!
//! A call is refused when a name is not saved, when text surrounds a placeholder, when Guard did
//! not start the browser, when it cannot confirm the page, or when the page is on another site.
//! These hold in Watch mode too: nothing could type the value there, and the agent has to know.
//!
//! The first use of a secret asks, whatever grant covers the page. After a person approved it, a
//! call that types nothing else is quiet on the bound site. A call that also types other text, or
//! that sends the form as it types, is decided like any other typing.

use std::collections::BTreeMap;
use std::path::Path;

use guard_command::browser_driver_compile::CompiledBrowserToolV1;
use guard_command::browser_driver_match::{match_browser_driver, BrowserToolCallIdentity};
use guard_command::browser_first_party_drivers::first_party_browser_drivers;
use guard_command::browser_hook_mcp::HookBrowserMcpCall;
use guard_contracts::BrowserVerbV1;
use serde_json::{Map, Value};

use crate::browser_secrets::{entries, mentions_placeholder, named_by, Entry};

/// What the decision says when only the secret's own approval allowed the typing.
pub(crate) const BOUND: &str = "This saved secret was approved for this site.";

/// A decision reason and the plain line the agent reads.
pub(crate) type Refusal = (&'static str, &'static str);

const NOT_WHOLE: Refusal = (
    "browser_secret_not_whole",
    "A saved secret has to be the whole text of a field, with nothing around it. Nothing was typed.",
);
const NOT_READY: Refusal = (
    "browser_secret_not_ready",
    "Saved secrets are typed only in a browser Guard started for this agent. Nothing was typed.",
);
const UNREADABLE: Refusal = (
    "browser_secrets_unreadable",
    "Guard could not read the list of saved secrets on this device. Nothing was typed.",
);
const UNKNOWN_NAME: Refusal = (
    "browser_secret_unknown",
    "No secret is saved under this name on this device. The user can add one with `hol-guard browser secret add`. Nothing was typed.",
);
const PAGE_UNKNOWN: Refusal = (
    "browser_secret_page_unknown",
    "Guard could not confirm which page the browser is on, so the saved secret was not typed. Open the page again, then retry.",
);
const OTHER_SITE: Refusal = (
    "browser_secret_other_site",
    "This secret is saved for a different site than the page the browser is on. Nothing was typed.",
);

/// Arguments whose text a typing tool types, alone or inside a form's field list. A placeholder
/// anywhere else, such as in the name of the field, is plain text: nothing is typed for it.
pub(crate) const TYPED_KEYS: [&str; 3] = ["text", "value", "values"];

/// The secrets one call's arguments name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Named {
    /// Each name and how many fields hold it.
    pub(crate) uses: BTreeMap<String, usize>,
    /// Text surrounds a placeholder, or its name could never be saved.
    broken: bool,
    /// The call also types other text, or sends the form as it types.
    more: bool,
}

/// What `arguments` ask Guard to type, if anything.
pub(crate) fn named(arguments: &Map<String, Value>) -> Option<Named> {
    let mut named = Named::default();
    collect(arguments, &mut named);
    if named.uses.is_empty() && !named.broken {
        return None;
    }
    named.more |= submits(arguments);
    Some(named)
}

fn collect(object: &Map<String, Value>, named: &mut Named) {
    for (key, value) in object {
        visit(TYPED_KEYS.contains(&key.as_str()), value, named);
    }
}

/// Reads one argument; `typed` says the tool types its text.
fn visit(typed: bool, value: &Value, named: &mut Named) {
    match value {
        Value::Array(items) => {
            for item in items {
                visit(typed, item, named);
            }
        }
        Value::Object(object) => collect(object, named),
        Value::String(text) if typed => match named_by(text) {
            Some(name) => *named.uses.entry(name.to_owned()).or_default() += 1,
            None => {
                named.broken |= mentions_placeholder(text);
                named.more = true;
            }
        },
        Value::Null => {}
        _ => named.more |= typed,
    }
}

/// Whether the call presses a key that sends the form (`submit`, `submitKey`).
fn submits(arguments: &Map<String, Value>) -> bool {
    arguments.iter().any(|(key, value)| {
        key.to_ascii_lowercase().starts_with("submit")
            && !matches!(value, Value::Null | Value::Bool(false))
    })
}

/// Whether `call` is a tool that types into the page. Any other call may hold a placeholder as
/// plain text: nothing types it, and the relay swaps nothing in for it.
pub(crate) fn types_text(
    call: &BrowserToolCallIdentity<'_>,
    arguments: &Map<String, Value>,
) -> bool {
    let tool =
        match_browser_driver(first_party_browser_drivers(), call).and_then(|matched| matched.tool);
    let operation = match tool {
        Some(CompiledBrowserToolV1::Fixed(operation)) => Some(operation),
        Some(CompiledBrowserToolV1::Discriminated {
            discriminator,
            cases,
        }) => arguments
            .get(discriminator)
            .and_then(Value::as_str)
            .and_then(|case| cases.get(case)),
        _ => None,
    };
    operation.is_some_and(|operation| operation.verb == BrowserVerbV1::Type)
}

/// Whether a browser call an AI tool's hook read types a saved secret by its placeholder.
pub(crate) fn hook_types_saved_secret(call: &HookBrowserMcpCall) -> bool {
    let (Some(tool), Some(arguments)) =
        (call.artifact.command.as_deref(), call.arguments.as_object())
    else {
        return false;
    };
    let server = call.artifact.metadata.get("server_name");
    let identity = BrowserToolCallIdentity::named(tool, server.and_then(Value::as_str), Some(tool));
    named(arguments).is_some() && types_text(&identity, arguments)
}

/// The page a fill is decided on.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Page<'a> {
    pub(crate) url: &'a str,
    pub(crate) confirmed: bool,
}

/// How a call that names saved secrets stands before the tool policy runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Fill {
    Refused(Refusal),
    /// These named secrets, all saved for the page's site, wait for their first approval.
    First {
        secrets: Vec<Entry>,
    },
    /// Every named secret was approved on this site. `quiet` when the call types nothing else.
    Bound {
        quiet: bool,
    },
}

impl Fill {
    pub(crate) fn refusal(&self) -> Option<Refusal> {
        match self {
            Self::Refused(refusal) => Some(*refusal),
            Self::First { .. } | Self::Bound { .. } => None,
        }
    }

    /// Whether only a confirmed page is missing.
    pub(crate) fn needs_page(&self) -> bool {
        *self == Self::Refused(PAGE_UNKNOWN)
    }

    pub(crate) fn asks_first(&self) -> bool {
        matches!(self, Self::First { .. })
    }

    pub(crate) fn is_quiet(&self) -> bool {
        matches!(self, Self::Bound { quiet: true })
    }

    /// A person let the first use through, so the next one on this site is quiet. A list that
    /// cannot be written only means Guard asks again.
    pub(crate) fn approved(&self, guard_home: &Path) {
        if let Self::First { secrets } = self {
            for secret in secrets {
                let _ = crate::browser_secrets::mark_approved(guard_home, secret);
            }
        }
    }
}

/// Where a call that names `named` stands on `page`. `ready` says the relay started the browser
/// and can swap the value in.
pub(crate) fn standing(
    guard_home: &Path,
    named: &Named,
    ready: bool,
    page: Option<Page<'_>>,
) -> Fill {
    if named.broken {
        return Fill::Refused(NOT_WHOLE);
    }
    if !ready {
        return Fill::Refused(NOT_READY);
    }
    let Ok(saved) = entries(guard_home) else {
        return Fill::Refused(UNREADABLE);
    };
    let mut wanted = Vec::new();
    for name in named.uses.keys() {
        match saved.iter().find(|entry| entry.name == *name) {
            Some(entry) => wanted.push(entry),
            None => return Fill::Refused(UNKNOWN_NAME),
        }
    }
    let Some(site) = page
        .filter(|page| page.confirmed)
        .and_then(|page| guard_browser_relay::targets::origin(page.url))
    else {
        return Fill::Refused(PAGE_UNKNOWN);
    };
    if wanted.iter().any(|entry| entry.site != site) {
        return Fill::Refused(OTHER_SITE);
    }
    let secrets: Vec<Entry> = wanted
        .into_iter()
        .filter(|entry| !entry.approved)
        .cloned()
        .collect();
    if secrets.is_empty() {
        Fill::Bound { quiet: !named.more }
    } else {
        Fill::First { secrets }
    }
}

#[cfg(test)]
#[path = "browser_fill_tests.rs"]
mod tests;
