//! What one call's own arguments name, for its card (Browser Protection Next, BPN-T083 to
//! BPN-T085): what a script touches, the permissions a call grants, and the sign-in file it
//! saves or loads. The card shows these. No decision reads them.

use std::collections::BTreeSet;
use std::io::Read;
use std::path::Path;

use guard_contracts::{
    BrowserCallFactsV1, BrowserSignInFileUseV1, BrowserSignInFileV1, BrowserUploadStrictV1,
};
use serde_json::{Map, Value};

use crate::browser_driver_compile::{CompiledBrowserOperationV1, CompiledBrowserToolV1};
use crate::browser_driver_match::BrowserDriverMatch;
use crate::browser_script_scan::script_touches;
use crate::browser_sign_in_state::file_use;

/// The largest sign-in file the card counts sites in.
const MAX_STATE_BYTES: u64 = 8 * 1024 * 1024;

/// Protocol commands that carry a script, and the parameter it is in.
const SCRIPT_COMMANDS: [(&str, &str); 5] = [
    ("Runtime.evaluate", "expression"),
    ("Runtime.callFunctionOn", "functionDeclaration"),
    ("Runtime.compileScript", "expression"),
    ("Page.addScriptToEvaluateOnLoad", "scriptSource"),
    ("Page.addScriptToEvaluateOnNewDocument", "source"),
];

/// Where a call's file names resolve, and which of them the caller knows are secret-shaped.
pub struct CallPlaces<'a> {
    pub workspace: Option<&'a Path>,
    pub home: Option<&'a Path>,
    /// Whether a text was redacted or cut short before it was stored.
    pub secret: &'a dyn Fn(&str) -> bool,
    /// Whether a sign-in file may be looked up on disk. A preview shows only the name it was given.
    pub open_files: bool,
}

fn operation<'a>(
    tool: &'a CompiledBrowserToolV1,
    arguments: &Map<String, Value>,
) -> Option<&'a CompiledBrowserOperationV1> {
    match tool {
        CompiledBrowserToolV1::Fixed(operation) => Some(operation),
        CompiledBrowserToolV1::Discriminated {
            discriminator,
            cases,
        } => cases.get(arguments.get(discriminator)?.as_str()?),
        CompiledBrowserToolV1::CdpPassthrough { .. } => None,
    }
}

/// The facts of one matched call.
#[must_use]
pub fn call_facts(
    matched: &BrowserDriverMatch<'_, '_>,
    arguments: &Map<String, Value>,
    places: &CallPlaces<'_>,
) -> BrowserCallFactsV1 {
    let mut facts = BrowserCallFactsV1::default();
    let Some(tool) = matched.tool else {
        return facts;
    };
    if let CompiledBrowserToolV1::CdpPassthrough { method, params } = tool {
        let find = |pointers: &[String]| pointers.iter().find_map(|key| arguments.get(key));
        let Some(method) = find(method).and_then(Value::as_str) else {
            return facts;
        };
        let params = find(params);
        facts.permissions =
            crate::browser_permission::granted_permissions(method, params).unwrap_or_default();
        let script = SCRIPT_COMMANDS
            .iter()
            .find(|(command, _)| *command == method)
            .and_then(|(_, key)| params?.get(key)?.as_str());
        facts.script_touches = script.map(script_touches);
        facts.script_partial = script.is_some_and(places.secret);
        return facts;
    }
    let Some(operation) = operation(tool, arguments) else {
        return facts;
    };
    let scripts: Vec<&str> = operation
        .pointers
        .script
        .iter()
        .filter_map(|key| arguments.get(key).and_then(Value::as_str))
        .collect();
    if !scripts.is_empty() {
        facts.script_touches = Some(script_touches(&scripts.join("\n")));
        facts.script_partial = scripts.iter().any(|script| (places.secret)(script));
    }
    facts.sign_in_file = file_use(operation).map(|direction| {
        let name = operation
            .pointers
            .file
            .iter()
            .find_map(|key| arguments.get(key).and_then(Value::as_str))
            .map(str::trim)
            .filter(|name| !name.is_empty());
        sign_in_file(direction, name, places)
    });
    facts
}

fn sign_in_file(
    direction: BrowserSignInFileUseV1,
    name: Option<&str>,
    places: &CallPlaces<'_>,
) -> BrowserSignInFileV1 {
    if !places.open_files {
        return BrowserSignInFileV1 {
            direction,
            file: name.map(|name| guard_contracts::BrowserCardFileV1 {
                name: name.to_owned(),
                size: None,
                strict: None,
            }),
            sites: None,
        };
    }
    let found =
        name.map(|name| crate::browser_upload_files::one_file(name, places.workspace, places.home));
    let hidden = name.is_some_and(places.secret);
    let sites = found
        .as_ref()
        .filter(|_| direction == BrowserSignInFileUseV1::Load && !hidden)
        .and_then(|(path, _)| sites_inside(path));
    let file = found.map(|(_, mut file)| {
        if hidden {
            file.strict = Some(BrowserUploadStrictV1::SecretShaped);
        }
        file
    });
    BrowserSignInFileV1 {
        direction,
        file,
        sites,
    }
}

/// How many sites a sign-in file holds cookies or storage for. Only the count leaves here.
fn sites_inside(path: &Path) -> Option<usize> {
    let metadata = std::fs::metadata(path).ok()?;
    if !metadata.is_file() || metadata.len() > MAX_STATE_BYTES {
        return None;
    }
    let mut text = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(MAX_STATE_BYTES)
        .read_to_end(&mut text)
        .ok()?;
    let state: Value = serde_json::from_slice(&text).ok()?;
    let list = |key: &str| state.get(key).and_then(Value::as_array);
    if list("cookies").is_none() && list("origins").is_none() {
        return None;
    }
    let cookies = list("cookies").into_iter().flatten().filter_map(|cookie| {
        let domain = cookie.get("domain")?.as_str()?;
        Some(domain.trim_start_matches('.').to_ascii_lowercase())
    });
    let stored = list("origins").into_iter().flatten().filter_map(|entry| {
        let address = url::Url::parse(entry.get("origin")?.as_str()?).ok()?;
        address.host_str().map(str::to_owned)
    });
    Some(
        cookies
            .chain(stored)
            .filter(|host| !host.is_empty())
            .map(|host| crate::browser_card_site::registrable_domain(&host).unwrap_or(host))
            .collect::<BTreeSet<_>>()
            .len(),
    )
}

#[cfg(test)]
#[path = "browser_call_facts_tests.rs"]
mod tests;
