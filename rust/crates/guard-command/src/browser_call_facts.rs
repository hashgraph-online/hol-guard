//! What one call's own arguments name, for its card (Browser Protection Next, BPN-T083 to
//! BPN-T085): what a script touches, the permissions a call grants, and the sign-in file it
//! saves or loads. The card shows these. No decision reads them.

use std::path::Path;

use guard_contracts::{
    BrowserCallFactsV1, BrowserCardFileV1, BrowserPageToolV1, BrowserSignInFileUseV1,
    BrowserSignInFileV1, BrowserUploadStrictV1,
};
use serde_json::{Map, Value};

use crate::browser_driver_compile::{CompiledBrowserOperationV1, CompiledBrowserToolV1};
use crate::browser_driver_match::BrowserDriverMatch;
use crate::browser_script_scan::script_touches;
use crate::browser_sign_in_state::file_use;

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
    /// Whether to look up file metadata only. Neither preview nor approval reads its contents.
    pub inspect_file_metadata: bool,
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
    facts.page_tool =
        crate::browser_page_tool::is_page_tool(matched.tool_name).then(|| BrowserPageToolV1 {
            name: crate::browser_page_tool::given_name(arguments)
                .filter(|name| !(places.secret)(name))
                .map(str::to_owned),
        });
    facts
}

fn hidden_sign_in_file(strict: BrowserUploadStrictV1) -> BrowserCardFileV1 {
    BrowserCardFileV1 {
        name: "Hidden sign-in file".to_owned(),
        size: None,
        strict: Some(strict),
    }
}

fn sign_in_file(
    direction: BrowserSignInFileUseV1,
    name: Option<&str>,
    places: &CallPlaces<'_>,
) -> BrowserSignInFileV1 {
    let file = name.map(|name| {
        // Never resolve an argument the caller already redacted or cut short.
        if (places.secret)(name) {
            return hidden_sign_in_file(BrowserUploadStrictV1::SecretShaped);
        }
        if !places.inspect_file_metadata {
            return BrowserCardFileV1 {
                name: name.to_owned(),
                size: None,
                strict: None,
            };
        }
        let (_, card) = crate::browser_upload_files::one_file(name, places.workspace, places.home);
        match card.strict {
            Some(strict) => hidden_sign_in_file(strict),
            None => card,
        }
    });
    // This is a preapproval card, not permission to read a sign-in file.
    // Keep the optional wire field for older consumers; never populate it here.
    BrowserSignInFileV1 {
        direction,
        file,
        sites: None,
    }
}

#[cfg(test)]
#[path = "browser_call_facts_tests.rs"]
mod tests;
