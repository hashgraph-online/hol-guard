//! Browser MCP semantic authority. Python transports artifacts and arguments.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::OnceLock;

use guard_contracts::{
    BrowserAutomationIntentV1, BrowserIntentV1, BrowserMcpArgumentsV1, BrowserMcpArtifactV1,
    BrowserMcpDisplayIntentV1, BrowserMcpRequestV1, BrowserMcpResultV1, BrowserMethodV1,
    BrowserProfileModeV1, BrowserSensitiveSurfaceV1,
};
use regex::{Regex, RegexBuilder, RegexSet, RegexSetBuilder};
use serde::de::{MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{Map, Value};

use crate::browser_action_target::browser_target;
use crate::browser_first_party_drivers::{
    first_party_operation_intent, first_party_profile_mode, first_party_server_driver,
    BROWSERMCP_DRIVER_ID, CHROME_DEVTOOLS_DRIVER_ID, PLAYWRIGHT_DRIVER_ID, PUPPETEER_DRIVER_ID,
};
use crate::browser_new_tab::intent_with_arguments;
use crate::browser_relay_intent::{is_relayed, relayed_call};
use crate::cloud_audit_sync::{urlparse_path_end, urlsplit, urlunsplit, UrlSplit};
use crate::local_supply_chain::{unquote_plus, urlencode};
use crate::target_identities::py_str;

include!("browser_mcp_patterns.rs");

struct Patterns {
    server: RegexSet,
    package: RegexSet,
    chrome: Regex,
    playwright: Regex,
    puppeteer: Regex,
    browsermcp: Regex,
    other_browser: Regex,
    navigation: RegexSet,
    inspect: RegexSet,
    interact: RegexSet,
    transfer: RegexSet,
    privileged: RegexSet,
}

fn patterns() -> &'static Patterns {
    static PATTERNS: OnceLock<Patterns> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        let set = |expressions: &[&str]| {
            RegexSetBuilder::new(expressions)
                .case_insensitive(true)
                .build()
                .expect("static browser regex set")
        };
        let regex = |expression: &str| {
            RegexBuilder::new(expression)
                .case_insensitive(true)
                .build()
                .expect("static browser regex")
        };
        Patterns {
            server: set(BROWSER_SERVER_NAME_PATTERNS),
            package: set(BROWSER_PACKAGE_PATTERNS),
            chrome: regex(r"chrome[\-_\s\x{001c}-\x{001f}]?devtools"),
            playwright: regex(r"@playwright/mcp|playwright"),
            puppeteer: regex(r"puppeteer"),
            browsermcp: regex(r"browsermcp"),
            other_browser: regex(r"browser[\-_\s\x{001c}-\x{001f}]?(tools|mcp)|puppeteer"),
            navigation: set(NAVIGATION_PATTERNS),
            inspect: set(INSPECT_PATTERNS),
            interact: set(INTERACT_PATTERNS),
            transfer: set(TRANSFER_PATTERNS),
            privileged: set(PRIVILEGED_PATTERNS),
        }
    })
}

// CPython IGNORECASE also folds dotless i and long s. Callers have already
// applied str.lower(), including its dotted-I expansion.
fn regex_text(text: &str) -> Cow<'_, str> {
    if text.contains(['\u{0131}', '\u{017f}']) {
        Cow::Owned(
            text.chars()
                .map(|ch| match ch {
                    '\u{0131}' => 'i',
                    '\u{017f}' => 's',
                    other => other,
                })
                .collect(),
        )
    } else {
        Cow::Borrowed(text)
    }
}

fn optional_str(value: Option<&Value>) -> Option<&str> {
    value
        .and_then(Value::as_str)
        .map(|text| {
            text.trim_matches(|ch: char| {
                ch.is_whitespace() || matches!(ch, '\u{001c}'..='\u{001f}')
            })
        })
        .filter(|text| !text.is_empty())
}

/// The profile claiming `server` by its exact registered name, in the current protection mode.
fn profile_server(server: &str) -> Option<&'static str> {
    (crate::browser_provider_switches::browser_protection_mode()
        == crate::browser_provider_switches::BrowserProtectionMode::Current)
        .then(|| first_party_server_driver(&server.to_lowercase()))
        .flatten()
}

fn scalar_text(value: Option<&Value>) -> Cow<'_, str> {
    match value {
        None => Cow::Borrowed(""),
        Some(Value::String(text)) => Cow::Borrowed(text),
        Some(value) => Cow::Owned(py_str(value)),
    }
}

pub(crate) fn is_browser_server(artifact: &BrowserMcpArtifactV1) -> bool {
    let server = scalar_text(artifact.metadata.get("server_name"));
    let mut combined = String::with_capacity(server.len() + artifact.name.len() + 1);
    combined.extend(server.chars().flat_map(char::to_lowercase));
    combined.push(' ');
    combined.extend(artifact.name.chars().flat_map(char::to_lowercase));
    let matchers = patterns();
    if matchers.server.is_match(&regex_text(&combined)) || profile_server(&server).is_some() {
        return true;
    }
    if let Some(identity) = artifact
        .metadata
        .get("mcp_server_identity")
        .and_then(Value::as_object)
    {
        let package = scalar_text(identity.get("package_name")).to_lowercase();
        if matchers.package.is_match(&regex_text(&package)) {
            return true;
        }
    }
    if artifact
        .metadata
        .get("mcp_tool_identity")
        .is_some_and(Value::is_object)
    {
        let operation = artifact
            .command
            .as_deref()
            .filter(|text| !text.is_empty())
            .unwrap_or(&artifact.name)
            .to_lowercase();
        return [
            "browser_",
            "navigate",
            "screenshot",
            "snapshot",
            "click",
            "page",
        ]
        .iter()
        .any(|marker| operation.contains(marker))
            && ["browser", "chrome", "playwright", "devtools", "puppeteer"]
                .iter()
                .any(|marker| combined.contains(marker));
    }
    false
}

pub fn classify_operation(operation: &str, server_name: &str) -> Option<BrowserIntentV1> {
    classify_operation_in(
        crate::browser_provider_switches::browser_protection_mode(),
        operation,
        server_name,
    )
}

/// [`classify_operation`] under `mode`. The legacy rollback path classifies on the pattern tables
/// alone, as before driver profiles.
pub fn classify_operation_in(
    mode: crate::browser_provider_switches::BrowserProtectionMode,
    operation: &str,
    server_name: &str,
) -> Option<BrowserIntentV1> {
    use BrowserIntentV1::*;
    let operation = operation.to_lowercase();
    let server = server_name.to_lowercase();
    let server = regex_text(&server);
    let matchers = patterns();
    let chrome = matchers.chrome.is_match(&server);
    let playwright = matchers.playwright.is_match(&server);
    let puppeteer = matchers.puppeteer.is_match(&server);
    let browsermcp = matchers.browsermcp.is_match(&server);
    let profiles = mode == crate::browser_provider_switches::BrowserProtectionMode::Current;
    // A server registered under the exact name a profile claims, such as `browser-use`.
    let named = profiles
        .then(|| first_party_server_driver(&server_name.to_lowercase()))
        .flatten();
    if let Some(intent) =
        named.and_then(|driver_id| first_party_operation_intent(driver_id, &operation))
    {
        return Some(intent);
    }
    for (claimed, driver_id) in [
        (chrome, CHROME_DEVTOOLS_DRIVER_ID),
        (playwright, PLAYWRIGHT_DRIVER_ID),
        (puppeteer, PUPPETEER_DRIVER_ID),
        (browsermcp, BROWSERMCP_DRIVER_ID),
    ] {
        if claimed && profiles {
            if let Some(intent) = first_party_operation_intent(driver_id, &operation) {
                return Some(intent);
            }
        }
    }
    if chrome
        || playwright
        || puppeteer
        || browsermcp
        || named.is_some()
        || matchers.other_browser.is_match(&server)
    {
        let operation = regex_text(&operation);
        for (expressions, intent) in [
            (&matchers.navigation, Navigation),
            (&matchers.privileged, Privileged),
            (&matchers.transfer, Transfer),
            (&matchers.interact, Interact),
            (&matchers.inspect, Inspect),
        ] {
            if expressions.is_match(&operation) {
                return Some(intent);
            }
        }
    }
    None
}

enum ArgumentValues<'a> {
    Borrowed(BTreeMap<&'a str, &'a Value>),
    Object(&'a Map<String, Value>),
    Parsed(Map<String, Value>),
}

impl ArgumentValues<'_> {
    fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Self::Borrowed(values) => values.get(key).copied(),
            Self::Object(values) => values.get(key),
            Self::Parsed(values) => values.get(key),
        }
    }

    fn entries(&self) -> impl Iterator<Item = (&str, &Value)> {
        self.keys()
            .filter_map(|key| self.get(key).map(|value| (key, value)))
    }

    fn contains_key(&self, key: &str) -> bool {
        self.get(key).is_some()
    }

    fn keys(&self) -> impl Iterator<Item = &str> {
        let (borrowed, parsed) = match self {
            Self::Borrowed(values) => (Some(values), None),
            Self::Parsed(values) => (None, Some(values)),
            Self::Object(values) => (None, Some(*values)),
        };
        borrowed
            .into_iter()
            .flat_map(|values| values.keys().copied())
            .chain(
                parsed
                    .into_iter()
                    .flat_map(|values| values.keys().map(String::as_str)),
            )
    }
}

struct Arguments<'a> {
    values: ArgumentValues<'a>,
    volatile: Vec<String>,
}

#[derive(Default)]
struct ParsedArguments {
    values: Map<String, Value>,
    volatile: Vec<String>,
}

impl<'de> Deserialize<'de> for ParsedArguments {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ArgumentVisitor;
        impl<'de> Visitor<'de> for ArgumentVisitor {
            type Value = ParsedArguments;
            fn expecting(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                out.write_str("a browser argument object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<ParsedArguments, A::Error> {
                let mut arguments = ParsedArguments::default();
                while let Some((key, value)) = map.next_entry::<String, Value>()? {
                    if VOLATILE_FIELDS.binary_search(&key.as_str()).is_ok()
                        && !arguments.values.contains_key(&key)
                    {
                        arguments.volatile.push(key.clone());
                    }
                    arguments.values.insert(key, value);
                }
                Ok(arguments)
            }
        }
        deserializer.deserialize_map(ArgumentVisitor)
    }
}

fn arguments(value: &BrowserMcpArgumentsV1) -> Result<Arguments<'_>, &'static str> {
    match value {
        BrowserMcpArgumentsV1::Mapping { entries } => {
            let mut values = BTreeMap::new();
            let mut volatile = Vec::new();
            for (key, value) in entries {
                if values.insert(key.as_str(), value).is_some() {
                    return Err("native_browser_argument_key_duplicated");
                }
                if VOLATILE_FIELDS.binary_search(&key.as_str()).is_ok() {
                    volatile.push(key.clone());
                }
            }
            Ok(Arguments {
                values: ArgumentValues::Borrowed(values),
                volatile,
            })
        }
        BrowserMcpArgumentsV1::Json { text } => {
            let parsed: ParsedArguments = serde_json::from_str(text).unwrap_or_default();
            Ok(Arguments {
                values: ArgumentValues::Parsed(parsed.values),
                volatile: parsed.volatile,
            })
        }
        BrowserMcpArgumentsV1::Other => Ok(Arguments {
            values: ArgumentValues::Parsed(Map::new()),
            volatile: Vec::new(),
        }),
    }
}

fn tool_operation(artifact: &BrowserMcpArtifactV1) -> &str {
    if let Some(command) = artifact
        .command
        .as_deref()
        .filter(|command| !command.is_empty())
    {
        return command;
    }
    if let Some(name) = artifact
        .metadata
        .get("mcp_tool_identity")
        .and_then(Value::as_object)
        .and_then(|identity| optional_str(identity.get("tool_name")))
    {
        return name;
    }
    artifact.name.rsplit(':').next().unwrap_or(&artifact.name)
}

fn target_url<'a>(values: &'a ArgumentValues<'_>) -> Option<&'a str> {
    for key in URL_ARGUMENT_KEYS {
        if let Some(url) = optional_str(values.get(key)) {
            return Some(url);
        }
    }
    if let Some(url) = values
        .get("locator")
        .and_then(Value::as_object)
        .and_then(|locator| optional_str(locator.get("url")))
    {
        return Some(url);
    }
    values
        .get("arguments")
        .and_then(Value::as_object)
        .and_then(|nested| optional_str(nested.get("url")))
}

/// An explicit local URL argument, independent of the page the driver reports.
/// The relay uses this only to avoid recording a source probe as a site grant.
pub fn has_explicit_local_destination(arguments: &Value) -> bool {
    let values = match arguments {
        Value::Object(object) => ArgumentValues::Object(object),
        Value::String(text) => match serde_json::from_str::<Value>(text) {
            Ok(Value::Object(object)) => ArgumentValues::Parsed(object),
            _ => return false,
        },
        _ => return false,
    };
    let is_local = |url: Option<&str>| {
        url.and_then(crate::browser_local_reach::reach)
            == Some(crate::browser_local_reach::Reach::Local)
    };
    is_local(target_url(&values))
        || is_local(
            relayed_call(values.get("method"), values.get("params")).and_then(|call| call.url),
        )
}

fn hostname(parts: &UrlSplit) -> Option<&str> {
    let netloc = parts.netloc.rsplit('@').next().unwrap_or(&parts.netloc);
    let host = if let Some(bracketed) = netloc.strip_prefix('[') {
        bracketed.split_once(']')?.0
    } else {
        netloc.split(':').next()?
    };
    (!host.is_empty()).then_some(host)
}

fn domain(parts: &UrlSplit) -> Option<String> {
    let host = hostname(parts)?;
    // urllib preserves the case of an IPv6 zone identifier.
    Some(if let Some((address, zone)) = host.split_once('%') {
        format!("{}%{}", address.to_lowercase(), zone)
    } else {
        host.to_lowercase()
    })
}

fn path_prefix(parts: &UrlSplit) -> String {
    parts.path[..urlparse_path_end(parts)].to_owned()
}

fn query_key(key: &str) -> String {
    key.chars()
        .flat_map(char::to_lowercase)
        .filter(char::is_ascii_alphanumeric)
        .collect()
}

fn redacted_query(query: &str) -> String {
    let pairs: Vec<(String, String)> = query
        .split('&')
        .filter(|field| !field.is_empty())
        .map(|field| {
            let (key, value) = field.split_once('=').unwrap_or((field, ""));
            let key = unquote_plus(key);
            let value = if REDACT_QUERY_KEYS
                .binary_search(&query_key(&key).as_str())
                .is_ok()
            {
                "[redacted]".to_owned()
            } else {
                unquote_plus(value)
            };
            (key, value)
        })
        .collect();
    urlencode(&pairs)
}

fn redacted_fragment(fragment: &str) -> String {
    if fragment.is_empty() {
        return String::new();
    }
    if fragment.starts_with('/') || fragment.starts_with("!/") {
        return match fragment.split_once('?') {
            Some((route, query)) => format!("{route}?{}", redacted_query(query)),
            None => fragment.to_owned(),
        };
    }
    if !fragment.contains('=') {
        return String::new();
    }
    redacted_query(fragment)
}

fn redacted_url(parts: &UrlSplit) -> String {
    urlunsplit(
        &parts.scheme,
        &parts.netloc,
        &parts.path,
        &redacted_query(&parts.query),
        &redacted_fragment(&parts.fragment),
    )
}

fn profile_mode(metadata: &Map<String, Value>) -> BrowserProfileModeV1 {
    first_party_profile_mode(crate::browser_launch_args::launch_args(metadata))
}

/// The native sensitive-surface screens for one browser call. Driver profile projection unions
/// these flags into every action, so a profile can never hide a surface the screens see.
pub fn browser_sensitive_surfaces(
    operation: &str,
    arguments: &Map<String, Value>,
    metadata: &Map<String, Value>,
) -> Vec<BrowserSensitiveSurfaceV1> {
    sensitive_surfaces(operation, &ArgumentValues::Object(arguments), metadata)
}

fn sensitive_surfaces(
    operation: &str,
    values: &ArgumentValues<'_>,
    metadata: &Map<String, Value>,
) -> Vec<BrowserSensitiveSurfaceV1> {
    let mut surfaces = Vec::new();
    visit_sensitive_surfaces(operation, values, metadata, |surface| {
        if !surfaces.contains(&surface) {
            surfaces.push(surface);
        }
    });
    surfaces
}

fn visit_sensitive_surfaces(
    operation: &str,
    values: &ArgumentValues<'_>,
    metadata: &Map<String, Value>,
    mut add: impl FnMut(BrowserSensitiveSurfaceV1),
) {
    use BrowserSensitiveSurfaceV1::*;
    let operation = operation.to_lowercase();
    let description = metadata
        .get("tool_description")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_lowercase();
    let keys: Vec<String> = values.keys().map(|key| key.to_lowercase()).collect();
    let schema = metadata
        .get("tool_schema")
        .filter(|value| value.is_object());
    let mut schema_keys = Vec::new();
    fn collect(schema: &Value, depth: usize, keys: &mut Vec<String>) {
        if depth > 20 {
            return;
        }
        match schema {
            Value::Object(object) => {
                if let Some(properties) = object.get("properties").and_then(Value::as_object) {
                    keys.extend(properties.keys().map(|key| key.to_lowercase()));
                }
                for value in object.values() {
                    collect(value, depth + 1, keys);
                }
            }
            Value::Array(values) => {
                for value in values {
                    collect(value, depth + 1, keys);
                }
            }
            _ => (),
        }
    }
    if let Some(schema) = schema {
        collect(schema, 0, &mut schema_keys);
    }
    let active = |patterns: &[&str]| {
        patterns.iter().any(|pattern| {
            operation.contains(pattern)
                || description.contains(pattern)
                || keys.iter().any(|key| key.contains(pattern))
        })
    };
    let all = |patterns: &[&str]| {
        active(patterns)
            || patterns
                .iter()
                .any(|pattern| schema_keys.iter().any(|key| key.contains(pattern)))
    };
    let emulate_headers = operation == "emulate"
        && keys.iter().any(|key| {
            key.chars()
                .filter(|ch| *ch != '_')
                .eq("extrahttpheaders".chars())
        });
    if emulate_headers {
        add(AuthHeaders);
    }
    for (expressions, surface, active_only) in [
        (SENSITIVE_COOKIE_PATTERNS, Cookies, false),
        (SENSITIVE_STORAGE_PATTERNS, Storage, false),
        (SENSITIVE_AUTH_PATTERNS, AuthHeaders, false),
        (SENSITIVE_CDP_PATTERNS, Cdp, false),
        (SENSITIVE_SCRIPT_EVAL_PATTERNS, ScriptEval, true),
        (SENSITIVE_UPLOAD_PATTERNS, Upload, true),
        (SENSITIVE_DOWNLOAD_PATTERNS, Download, true),
        (SENSITIVE_CLIPBOARD_PATTERNS, Clipboard, false),
        (SENSITIVE_INTERCEPT_PATTERNS, NetworkIntercept, false),
    ] {
        if if active_only {
            active(expressions)
        } else {
            all(expressions)
        } && (surface != AuthHeaders || !emulate_headers)
        {
            add(surface);
        }
    }
    // A launch option counts only when the call supplies it under its own name: a description
    // or a schema that mentions one does not relaunch the browser.
    if keys
        .iter()
        .any(|key| SENSITIVE_LAUNCH_PATTERNS.contains(&key.as_str()))
    {
        add(Cdp);
    }
    if schema_keys.iter().any(|key| {
        SENSITIVE_PASSWORD_PATTERNS
            .iter()
            .any(|pattern| key.contains(pattern))
    }) {
        add(PasswordField);
    }
}

fn normalize(
    artifact: &BrowserMcpArtifactV1,
    raw_arguments: &BrowserMcpArgumentsV1,
) -> Result<Option<BrowserAutomationIntentV1>, &'static str> {
    normalize_with_arguments(artifact, || arguments(raw_arguments))
}

/// Approval hashing needs the intent AND the volatile-field list (the exact
/// /sensitive argument digests drop volatile keys before hashing).
pub fn normalize_approval_intent(
    artifact: &BrowserMcpArtifactV1,
    raw_arguments: &Value,
) -> Result<Option<BrowserAutomationIntentV1>, &'static str> {
    normalize_with_arguments(artifact, || {
        let (values, volatile) = match raw_arguments {
            Value::Object(values) => {
                let volatile = values
                    .keys()
                    .filter(|key| VOLATILE_FIELDS.binary_search(&key.as_str()).is_ok())
                    .cloned()
                    .collect();
                (ArgumentValues::Object(values), volatile)
            }
            Value::String(text) => {
                let parsed = match serde_json::from_str::<Value>(text) {
                    Ok(Value::Object(map)) => map,
                    _ => Map::new(),
                };
                let volatile = parsed
                    .keys()
                    .filter(|key| VOLATILE_FIELDS.binary_search(&key.as_str()).is_ok())
                    .cloned()
                    .collect();
                (ArgumentValues::Parsed(parsed), volatile)
            }
            _ => (ArgumentValues::Parsed(Map::new()), Vec::new()),
        };
        Ok(Arguments { values, volatile })
    })
}

fn normalize_with_arguments<'a>(
    artifact: &BrowserMcpArtifactV1,
    read_arguments: impl FnOnce() -> Result<Arguments<'a>, &'static str>,
) -> Result<Option<BrowserAutomationIntentV1>, &'static str> {
    let server = scalar_text(artifact.metadata.get("server_name"));
    let operation = tool_operation(artifact);
    if is_relayed(&server, operation) {
        let arguments = read_arguments()?;
        let Some(relayed) = relayed_call(
            arguments.values.get("method"),
            arguments.values.get("params"),
        ) else {
            return Ok(None);
        };
        let mut intent = intent_for(
            artifact,
            &server,
            operation,
            relayed.intent,
            relayed.url,
            &arguments,
        );
        intent.profile_mode = BrowserProfileModeV1::RemoteDebugging;
        for surface in relayed.sensitive_surfaces {
            if !intent.sensitive_surface_flags.contains(&surface) {
                intent.sensitive_surface_flags.push(surface);
            }
        }
        return Ok(Some(intent));
    }
    if !is_browser_server(artifact) {
        return Ok(None);
    }
    let Some(intent) = classify_operation(operation, &server) else {
        return Ok(None);
    };
    let arguments = read_arguments()?;
    let target = target_url(&arguments.values);
    // Only the tab tool's own `url` opens an address; other destination keys never promote it.
    let tab_url = optional_str(arguments.values.get("url"));
    let intent = intent_with_arguments(intent, operation, arguments.values.get("action"), tab_url);
    if reads_address_only(artifact, &server, operation, &arguments.values) {
        let read = BrowserIntentV1::Inspect;
        let mut filed = intent_for(artifact, &server, operation, read, target, &arguments);
        filed
            .sensitive_surface_flags
            .retain(|surface| *surface != BrowserSensitiveSurfaceV1::ScriptEval);
        return Ok(Some(filed));
    }
    Ok(Some(intent_for(
        artifact, &server, operation, intent, target, &arguments,
    )))
}

/// Whether the call only runs a tiny script that reads the page's address (PRD C10).
fn reads_address_only(
    artifact: &BrowserMcpArtifactV1,
    server: &str,
    operation: &str,
    values: &ArgumentValues<'_>,
) -> bool {
    crate::browser_quiet_step::reads_address_only(
        step_browser(artifact, server),
        server,
        operation,
        values.entries(),
    )
}

fn step_browser(
    artifact: &BrowserMcpArtifactV1,
    server: &str,
) -> crate::browser_quiet_step::StepBrowser {
    crate::browser_quiet_step::StepBrowser {
        profile: crate::browser_first_party_drivers::first_party_isolation(
            server,
            profile_mode(&artifact.metadata),
        ),
        debugging_or_shared_launch: crate::browser_launch_args::debugging_or_shared_launch(
            crate::browser_launch_args::launch_args(&artifact.metadata),
        ),
    }
}

/// The normalized intent of one browser call of kind `intent` whose own destination, if any,
/// is `target`. A call without one is placed on the page the browser reports.
fn intent_for(
    artifact: &BrowserMcpArtifactV1,
    server: &str,
    operation: &str,
    intent: BrowserIntentV1,
    target: Option<&str>,
    arguments: &Arguments<'_>,
) -> BrowserAutomationIntentV1 {
    let named_target = target;
    let target = target.or_else(|| optional_str(artifact.metadata.get("browser_current_page_url")));
    let parsed = target.and_then(|target| urlsplit(target).ok());
    let server_identity = artifact
        .metadata
        .get("mcp_server_identity")
        .and_then(Value::as_object);
    let tool_identity = artifact
        .metadata
        .get("mcp_tool_identity")
        .and_then(Value::as_object);
    use BrowserIntentV1::*;
    let method = match intent {
        Navigation => BrowserMethodV1::Navigate,
        Inspect => BrowserMethodV1::Read,
        Interact => BrowserMethodV1::Interact,
        Transfer => BrowserMethodV1::Upload,
        Privileged => BrowserMethodV1::Privileged,
    };
    BrowserAutomationIntentV1 {
        version: 1,
        intent,
        operation: operation.to_owned(),
        target_url: parsed
            .as_ref()
            .map(redacted_url)
            .or_else(|| target.map(str::to_owned)),
        target_origin: parsed
            .as_ref()
            .filter(|parts| !parts.scheme.is_empty() && !parts.netloc.is_empty())
            .map(|parts| format!("{}://{}", parts.scheme, parts.netloc)),
        target_domain: parsed.as_ref().and_then(domain),
        target_path_prefix: parsed.as_ref().map(path_prefix),
        method,
        profile_mode: profile_mode(&artifact.metadata),
        mcp_server_name: server.to_owned(),
        mcp_server_identity_hash: server_identity
            .and_then(|identity| optional_str(identity.get("identity_hash")))
            .map(str::to_owned),
        mcp_tool_name: operation.to_owned(),
        mcp_tool_identity_hash: tool_identity
            .and_then(|identity| optional_str(identity.get("identity_hash")))
            .map(str::to_owned),
        mcp_schema_hash: tool_identity
            .and_then(|identity| optional_str(identity.get("schema_hash")))
            .map(str::to_owned),
        sensitive_surface_flags: sensitive_surfaces(
            operation,
            &arguments.values,
            &artifact.metadata,
        ),
        volatile_fields_dropped: arguments.volatile.clone(),
        site_group: target.and_then(|target| browser_target(target, &[]).site_group),
        step_kind: crate::browser_step_kind::browser_step_kind(
            intent,
            operation,
            |key| arguments.values.get(key),
            crate::browser_step_kind::step_page(target, &artifact.metadata),
        ),
        secret_kind: secret_kind(
            is_relayed(server, operation),
            intent,
            operation,
            &arguments.values,
            named_target,
        ),
    }
}

fn display(
    intent: &BrowserMcpDisplayIntentV1,
    raw_arguments: &BrowserMcpArgumentsV1,
) -> Result<String, &'static str> {
    if let Some(domain) = intent
        .target_domain
        .as_ref()
        .filter(|domain| !domain.is_empty())
    {
        return Ok(domain.clone());
    }
    if let Some(origin) = intent
        .target_origin
        .as_ref()
        .filter(|origin| !origin.is_empty())
    {
        return Ok(origin.clone());
    }
    let arguments = arguments(raw_arguments)?;
    let operation = intent.operation.to_lowercase();
    let reads = operation.starts_with("get_") || operation.starts_with("read_");
    if operation.contains("network") {
        return Ok(if reads {
            "network request"
        } else {
            "network activity"
        }
        .to_owned());
    }
    if operation.contains("console") {
        return Ok(if reads {
            "console message"
        } else {
            "console messages"
        }
        .to_owned());
    }
    let element = [
        "uid",
        "ref",
        "selector",
        "element",
        "elementId",
        "nodeId",
        "backendNodeId",
        "from_uid",
        "to_uid",
    ]
    .iter()
    .any(|key| arguments.values.contains_key(key))
        || arguments
            .values
            .get("elements")
            .is_some_and(Value::is_array);
    let multiple = (arguments.values.contains_key("from_uid")
        && arguments.values.contains_key("to_uid"))
        || arguments
            .values
            .get("elements")
            .and_then(Value::as_array)
            .is_some_and(|values| values.len() > 1);
    if matches!(
        intent.intent,
        BrowserIntentV1::Interact | BrowserIntentV1::Transfer
    ) && element
    {
        return Ok(if multiple {
            "page elements"
        } else {
            "page element"
        }
        .to_owned());
    }
    Ok(match operation.as_str() {
        "list_pages" | "browser_list_pages" => "open pages",
        "select_page" | "close_page" | "browser_select_page" | "browser_close_page" => {
            "browser page"
        }
        _ => "current page",
    }
    .to_owned())
}

pub fn evaluate_browser_mcp(
    request: &BrowserMcpRequestV1,
) -> Result<BrowserMcpResultV1, &'static str> {
    Ok(match request {
        BrowserMcpRequestV1::Server { artifact } => BrowserMcpResultV1::Server {
            is_browser: is_browser_server(artifact),
        },
        BrowserMcpRequestV1::Classify {
            tool_operation,
            server_name,
        } => BrowserMcpResultV1::Classify {
            intent: classify_operation(tool_operation, server_name),
        },
        BrowserMcpRequestV1::Normalize {
            artifact,
            arguments,
        } => BrowserMcpResultV1::Normalize {
            intent: normalize(artifact, arguments)?.map(Box::new),
        },
        BrowserMcpRequestV1::Display {
            intent,
            arguments,
            card,
        } => BrowserMcpResultV1::Display {
            target: display(intent, arguments)?,
            card: card
                .as_deref()
                .map(crate::browser_card::browser_card)
                .transpose()?
                .map(Box::new),
        },
    })
}

pub(crate) struct BrowserRiskFacts {
    pub intent: BrowserIntentV1,
    pub external_domain: bool,
    pub shared_profile: bool,
    pub sensitive_surface: bool,
    /// The action targets Guard's own approval center (R-SELF).
    pub guard_origin: bool,
    /// Where the action lands, when Guard knows: its own URL argument, else the reported page for
    /// an action on that page. A history step or a tab switch with no URL leaves the reported
    /// page, so its destination is unknown.
    pub destination: Option<String>,
    pub profile: BrowserProfileModeV1,
    /// The server's launch arguments name a remote-debugging or shared-profile flag.
    pub debugging_or_shared_launch: bool,
    /// The high-stakes step the call takes, if any (PRD B3).
    pub step_kind: Option<guard_contracts::BrowserStepKindV1>,
    /// The kind of secret the call moves, if any (PRD B4).
    pub secret_kind: Option<guard_contracts::BrowserSecretKindV1>,
    /// The call changes the browser itself (PRD C9).
    pub browser_change: bool,
    /// The call saves or loads the browser's sign-in as a file (PRD C11).
    pub sign_in_state: bool,
    /// The call gives a page a strict permission (PRD C7).
    pub device_permission: bool,
    /// The call mocks requests to a loopback development server, in a throwaway browser (PRD C12).
    pub mocks_dev_server: bool,
    /// A local address opened from the open web, or a cloud metadata address (BPN-T066).
    pub local_reach: Option<&'static str>,
    pub opens_local_destination: bool,
}

/// Whether the page the driver reports is where this action lands. Inspection and interaction act
/// on it; of the navigations, only a reload or a wait stays on it.
fn current_page_is_destination(intent: &BrowserIntentV1, operation: &str) -> bool {
    if !matches!(intent, BrowserIntentV1::Navigation) {
        return true;
    }
    let name = operation.to_ascii_lowercase();
    let name = name.strip_prefix("browser_").unwrap_or(&name);
    name.starts_with("reload") || name.starts_with("wait_for")
}

/// The secret a driver tool's call or a relayed protocol command moves.
fn secret_kind(
    relayed: bool,
    intent: BrowserIntentV1,
    operation: &str,
    values: &ArgumentValues<'_>,
    url: Option<&str>,
) -> Option<guard_contracts::BrowserSecretKindV1> {
    if relayed {
        let method = values.get("method").and_then(Value::as_str);
        return crate::browser_secret_kind::protocol_secret_kind(method.unwrap_or_default(), url);
    }
    crate::browser_secret_kind::browser_secret_kind(intent, operation, |key| values.get(key), url)
}

pub(crate) fn browser_risk_facts(
    artifact: &BrowserMcpArtifactV1,
    raw_arguments: &Value,
) -> Option<BrowserRiskFacts> {
    let server = scalar_text(artifact.metadata.get("server_name"));
    let operation = tool_operation(artifact);
    let relayed = is_relayed(&server, operation);
    if !relayed && !is_browser_server(artifact) {
        return None;
    }
    let values = match raw_arguments {
        Value::Object(object) => ArgumentValues::Object(object),
        Value::String(text) => {
            let parsed = serde_json::from_str::<Value>(text).ok();
            ArgumentValues::Parsed(match parsed {
                Some(Value::Object(object)) => object,
                _ => Map::new(),
            })
        }
        _ => ArgumentValues::Parsed(Map::new()),
    };
    let (intent, argument_target, relayed_surfaces) = if relayed {
        let call = relayed_call(values.get("method"), values.get("params"))?;
        (call.intent, call.url, call.sensitive_surfaces)
    } else {
        let intent = classify_operation(operation, &server)?;
        let url = target_url(&values);
        let tab_url = optional_str(values.get("url"));
        let intent = intent_with_arguments(intent, operation, values.get("action"), tab_url);
        (intent, url, Vec::new())
    };
    let current_page = optional_str(artifact.metadata.get("browser_current_page_url"));
    let target = argument_target.or(current_page);
    let step_kind = if relayed {
        None
    } else {
        crate::browser_step_kind::browser_step_kind(
            intent,
            operation,
            |key| values.get(key),
            crate::browser_step_kind::step_page(target, &artifact.metadata),
        )
    };
    let secret_kind = secret_kind(relayed, intent, operation, &values, argument_target);
    let browser_change =
        crate::browser_change::call_changes_browser(relayed, &server, operation, |key| {
            values.get(key)
        });
    let destination = argument_target
        .or_else(|| current_page.filter(|_| current_page_is_destination(&intent, operation)));
    let navigation = crate::browser_local_reach::opens_destination(
        matches!(intent, BrowserIntentV1::Navigation),
        relayed
            .then(|| values.get("method").and_then(Value::as_str))
            .flatten(),
    );
    let local_reach = crate::browser_local_reach::step_reach(
        navigation,
        current_page,
        destination,
        &artifact.metadata,
    );
    let external_domain = target.is_some_and(|target| {
        !crate::browser_guard_origin::loopback_port(target).is_some_and(|(loopback, _)| loopback)
            && urlsplit(target).ok().is_some_and(|parts| {
                hostname(&parts).is_some_and(|domain| {
                    !domain.is_empty()
                        && !domain.eq_ignore_ascii_case("localhost")
                        && !matches!(domain, "127.0.0.1" | "::1")
                })
            })
    });
    let guard_origin = [
        target,
        optional_str(artifact.metadata.get("browser_current_page_url")),
    ]
    .into_iter()
    .flatten()
    .any(crate::browser_guard_origin::is_guard_origin);
    let mut surfaces = sensitive_surfaces(operation, &values, &artifact.metadata);
    let reads_address = !relayed && reads_address_only(artifact, &server, operation, &values);
    let intent = if reads_address {
        surfaces.retain(|surface| *surface != BrowserSensitiveSurfaceV1::ScriptEval);
        BrowserIntentV1::Inspect
    } else {
        intent
    };
    let mocks_dev_server = !relayed
        && crate::browser_quiet_step::mocks_dev_server(
            step_browser(artifact, &server),
            &server,
            operation,
            current_page,
            &surfaces,
            values.entries(),
        );
    let sensitive_surface = !surfaces.is_empty() || !relayed_surfaces.is_empty();
    let profile = if relayed {
        BrowserProfileModeV1::RemoteDebugging
    } else {
        profile_mode(&artifact.metadata)
    };
    // A delegated tool on a shared browser asks on every call: no grant covers it (PRD B2).
    let intent = if !relayed
        && crate::browser_first_party_drivers::first_party_delegated_on_shared(
            &server, operation, profile,
        ) {
        BrowserIntentV1::Privileged
    } else {
        intent
    };
    Some(BrowserRiskFacts {
        intent,
        external_domain,
        shared_profile: matches!(
            profile,
            BrowserProfileModeV1::Shared | BrowserProfileModeV1::RemoteDebugging
        ),
        sensitive_surface,
        guard_origin,
        destination: destination.map(str::to_owned),
        profile,
        debugging_or_shared_launch: crate::browser_launch_args::debugging_or_shared_launch(
            crate::browser_launch_args::launch_args(&artifact.metadata),
        ),
        step_kind,
        secret_kind,
        browser_change,
        sign_in_state: !relayed && crate::browser_sign_in_state::moves_sign_in(&server, operation),
        device_permission: relayed
            && values
                .get("method")
                .and_then(Value::as_str)
                .is_some_and(|method| {
                    crate::browser_permission::method_grants_strict(method, values.get("params"))
                }),
        mocks_dev_server,
        local_reach,
        opens_local_destination: navigation
            && destination.and_then(crate::browser_local_reach::reach)
                == Some(crate::browser_local_reach::Reach::Local),
    })
}

#[cfg(test)]
#[path = "browser_mcp_intent_driver_tests.rs"]
mod driver_tests;

#[cfg(test)]
#[path = "browser_mcp_intent_legacy_tests.rs"]
mod legacy_tests;
