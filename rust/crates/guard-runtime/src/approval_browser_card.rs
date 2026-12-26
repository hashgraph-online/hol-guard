//! The native browser approval card on a stored approval row (BP-T046).
//!
//! The approval read model attaches `browser_card` when the row's action envelope names a tool
//! that a first-party browser driver profile lists. The card is projected from the stored, already
//! redacted tool input, so it never holds more than the row does, and it never carries typed text.
//! A call no profile classifies has no card: the dashboard shows the generic MCP card for it and
//! never guesses from the tool's name.

use serde_json::{Map, Value};

use guard_command::browser_action_project::{
    project_screened_browser_action, BrowserProjection, BrowserProjectionContext,
};
use guard_command::browser_call_facts::{call_facts, CallPlaces};
use guard_command::browser_card::browser_card;
use guard_command::browser_card_text::always_allow_label;
use guard_command::browser_driver_compile::CompiledBrowserDriverV1;
use guard_command::browser_driver_match::{
    match_browser_driver, BrowserDriverMatch, BrowserToolCallIdentity,
};
use guard_command::browser_first_party_drivers::first_party_browser_drivers;
use guard_command::browser_hook_mcp::cursor_hook_server;
use guard_command::browser_upload_files::upload_files_marking;
use guard_contracts::{
    BrowserCardProviderFindingV1, BrowserCardRequestV1, BrowserInputPreviewClassV1,
    BrowserProfileModeV1, BrowserSecretKindV1, BrowserVerbV1,
};

/// The cached provider rows for one origin. The approval read model passes the provider cache;
/// a caller without one passes a closure that lists nothing.
pub(crate) type ProviderRows<'a> = &'a dyn Fn(&str) -> Vec<BrowserCardProviderFindingV1>;

/// Whether Guard has no earlier approval for this kind of secret on this origin (BPN-T075).
pub(crate) type FirstSecret<'a> = &'a dyn Fn(BrowserSecretKindV1, &str) -> bool;

/// Where the harness payload keeps the tool input, in the order the dashboard reads them.
const TOOL_INPUT_KEYS: [&str; 4] = ["tool_input", "toolInput", "toolArgs", "arguments"];
/// What hook and serializer redaction leave in place of a value: the key-based marker and the
/// asterisk masks the hook writes over secret-looking text (`*****`, `sk-*****`, `Bearer *****`).
const REDACTION_MARKERS: [&str; 3] = ["[redacted]", "[REDACTED]", "*****"];
/// What the hook appends to a stored excerpt it cut short; the stored length is not the real one.
const TRUNCATION_MARKER: char = '\u{2026}';

pub(crate) fn envelope_text<'a>(envelope: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    envelope
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

/// The server a stored Cursor `beforeMCPExecution` call implies. Cursor names no server, so the
/// hook route names it by the package the server's launch command runs (`cursor_hook_server`).
///
/// The stored launch command is cut short. When Guard's relay wraps the server, the cut drops the
/// `--command` that names the package, so the server the hook named when it filed the call is used
/// instead: `mcp_server_name` on the browser intent, kept only when the intent was filed for this
/// tool. Guard writes the intent; the agent does not.
pub(crate) fn launched_server(
    envelope: &Map<String, Value>,
    harness: &str,
    browser_intent: &Value,
) -> Option<String> {
    let raw = envelope.get("raw_payload_redacted")?;
    cursor_hook_server(harness, raw).or_else(|| filed_server(raw, harness, browser_intent))
}

fn filed_server(raw: &Value, harness: &str, browser_intent: &Value) -> Option<String> {
    let field = |value: &Value, key: &str| {
        value
            .get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .map(str::to_owned)
    };
    let source = field(raw, "cursor_source_hook_event").or_else(|| field(raw, "hook_event_name"));
    if harness != "cursor" || source.as_deref() != Some("beforeMCPExecution") {
        return None;
    }
    let tool = field(raw, "tool_name")?;
    (field(browser_intent, "mcp_tool_name").as_deref() == Some(tool.as_str()))
        .then(|| field(browser_intent, "mcp_server_name"))
        .flatten()
}

pub(crate) fn tool_input(envelope: &Map<String, Value>) -> Map<String, Value> {
    let Some(Value::Object(raw)) = envelope.get("raw_payload_redacted") else {
        return Map::new();
    };
    for key in TOOL_INPUT_KEYS {
        match raw.get(key) {
            Some(Value::Object(input)) => return input.clone(),
            Some(Value::String(encoded)) => {
                if let Ok(Value::Object(input)) = serde_json::from_str(encoded) {
                    return input;
                }
            }
            _ => {}
        }
    }
    Map::new()
}

fn holds_redaction(value: &Value) -> bool {
    match value {
        Value::String(text) => {
            REDACTION_MARKERS.iter().any(|marker| text.contains(marker))
                || text.ends_with(TRUNCATION_MARKER)
        }
        Value::Array(items) => items.iter().any(holds_redaction),
        Value::Object(fields) => fields.values().any(holds_redaction),
        _ => false,
    }
}

/// The user-facing name of a harness id, as the approval copy names it.
pub(crate) fn agent_name(harness: &str) -> &'static str {
    match harness {
        "claude-code" => "Claude Code",
        "codex" => "Codex",
        "copilot" => "Copilot",
        "cursor" => "Cursor",
        "devin" => "Devin",
        "opencode" => "OpenCode",
        "kimi" => "Kimi",
        "grok" => "Grok",
        "qoder" => "Qoder",
        "pi" => "Pi",
        "omp" => "Oh My Pi",
        "hermes" => "Hermes",
        "gemini" => "Gemini",
        _ => "The agent",
    }
}

/// How a stored call names its tool and server. Every reader of a stored browser call matches it
/// through this, so they agree on which driver it reached.
pub(crate) struct StoredBrowserCall<'a> {
    harness_tool_name: &'a str,
    mcp_server: Option<String>,
    mcp_tool: Option<&'a str>,
}

impl<'a> StoredBrowserCall<'a> {
    pub(crate) fn read(
        envelope: &'a Map<String, Value>,
        harness: &str,
        browser_intent: &Value,
    ) -> Option<Self> {
        let mcp_tool = envelope_text(envelope, "mcp_tool");
        let harness_tool_name = envelope_text(envelope, "tool_name").or(mcp_tool)?;
        let launched = launched_server(envelope, harness, browser_intent);
        Some(Self {
            harness_tool_name,
            // Cursor's bare tool name is the server's own tool name.
            mcp_tool: mcp_tool.or(launched.as_ref().map(|_| harness_tool_name)),
            mcp_server: envelope_text(envelope, "mcp_server")
                .map(str::to_owned)
                .or(launched),
        })
    }

    pub(crate) fn matched<'d>(
        &self,
        drivers: &'d [CompiledBrowserDriverV1],
    ) -> Option<BrowserDriverMatch<'d, '_>> {
        let call = BrowserToolCallIdentity::named(
            self.harness_tool_name,
            self.mcp_server.as_deref(),
            self.mcp_tool,
        );
        match_browser_driver(drivers, &call)
    }
}

/// The card for one stored approval, or `None` when no first-party profile classifies the call.
///
/// BP-T062: when the relay filed the call on a page whose site differs from the one a grant last
/// covered in the session (`left_granted_site` on `browser_intent`, see
/// `mcp_relay_decide_ask_row.rs`), the card says "Outside the site you allowed". When the session
/// first reached the page's site partway through the task (`first_visit_in_task`), it says
/// "First visit in this task". A call that names
/// no URL has no origin of its own; it then takes the page's site the intent was filed on, so the
/// headline, the site line and the provider findings all name where the session went.
pub(crate) fn approval_browser_card(
    envelope: &Value,
    harness: &str,
    browser_intent: &Value,
    provider_rows: ProviderRows<'_>,
    first_secret: FirstSecret<'_>,
) -> Option<Value> {
    let envelope = envelope.as_object()?;
    let call = StoredBrowserCall::read(envelope, harness, browser_intent)?;
    let matched = call.matched(first_party_browser_drivers())?;
    let arguments = tool_input(envelope);
    let context = BrowserProjectionContext {
        harness,
        ..BrowserProjectionContext::default()
    };
    let BrowserProjection::Classified(mut action) =
        project_screened_browser_action(&matched, &arguments, &Map::new(), &context)
    else {
        return None;
    };
    // BPN-T064: an upload lists every file it sends, with the strict ones marked.
    let uploads = (action.verb == BrowserVerbV1::Upload).then(|| {
        let workspace = envelope_text(envelope, "workspace").map(std::path::Path::new);
        let home = crate::vault_path_browse::user_home_dir();
        // A path the hook redacted was secret-shaped when it saw it, and its stand-in reads as
        // a workspace file. It stays strict, listed or counted past the list.
        upload_files_marking(&arguments, workspace, home.as_deref(), |path| {
            holds_redaction(&Value::String(path.to_owned()))
        })
    });
    let workspace = envelope_text(envelope, "workspace").map(std::path::Path::new);
    let home = crate::vault_path_browse::user_home_dir();
    let facts = call_facts(
        &matched,
        &arguments,
        &CallPlaces {
            workspace,
            home: home.as_deref(),
            secret: &|name| holds_redaction(&Value::String(name.to_owned())),
            inspect_file_metadata: true,
        },
    );
    // A redacted value was a secret when the hook saw it. Its stored stand-in has neither the
    // secret's class nor its length, so the card masks the input and names no length. A value the
    // hook cut short is treated the same way, because its stored length is not the real one.
    let saved_secrets = crate::browser_fill::named(&arguments)
        .map(|named| named.uses.into_keys().collect())
        .unwrap_or_default();
    let redacted = holds_redaction(&Value::Object(arguments));
    if redacted {
        if let Some(input) = action.input.as_mut() {
            input.preview_class = BrowserInputPreviewClassV1::LooksLikeSecret;
        }
    }
    let flag = |name: &str| browser_intent.get(name).and_then(Value::as_bool) == Some(true);
    let left_granted_site = flag("left_granted_site");
    let first_visit_in_task = flag("first_visit_in_task");
    // The step the decision filed wins: it read the whole element name and the open page, while
    // the stored arguments may be cut short. An Always allow binds to the filed step too.
    let filed_step = browser_intent
        .get("step_kind")
        .cloned()
        .and_then(|kind| serde_json::from_value(kind).ok());
    action.step_kind = filed_step.or(action.step_kind);
    // The stored call does not say how its browser was started. The hook read that from the launch
    // and filed it, and grants already go by the filed value.
    let filed_profile = browser_intent
        .get("profile_mode")
        .cloned()
        .and_then(|mode| serde_json::from_value(mode).ok());
    if let (BrowserProfileModeV1::Unknown, Some(mode)) =
        (action.session.profile_mode, filed_profile)
    {
        action.session.profile_mode = mode;
    }
    // The filed secret wins the same way, and the stored text may be redacted.
    let filed_secret = browser_intent
        .get("secret_kind")
        .cloned()
        .and_then(|kind| serde_json::from_value(kind).ok());
    action.secret_kind = filed_secret.or(action.secret_kind);
    // A step's Always allow is bound to the site it was filed on, so its card names that site too.
    // A card for a secret always names the site that receives it (PRD N4).
    let always_covers_site = left_granted_site
        || first_visit_in_task
        || action.step_kind.is_some()
        || action.secret_kind.is_some();
    // Any other step on a page the relay looked at shows the site too, but its Always allow covers
    // the exact step only.
    let mut site_from_page_only = false;
    if action.target.origin.is_none() {
        action.target.origin = browser_intent
            .get("target_origin")
            .and_then(Value::as_str)
            .filter(|origin| !origin.is_empty())
            .map(str::to_owned);
        site_from_page_only = action.target.origin.is_some() && !always_covers_site;
    }
    let provider_findings = action
        .target
        .origin
        .as_deref()
        .map(provider_rows)
        .unwrap_or_default();
    let first_secret_here = action
        .secret_kind
        .zip(action.target.origin.as_deref())
        .is_some_and(|(kind, origin)| first_secret(kind, origin));
    let exact_step_label = site_from_page_only
        .then(|| always_allow_label(action.verb, action.step_kind, action.secret_kind, &[], None));
    let request = BrowserCardRequestV1 {
        action: *action,
        agent: agent_name(harness).to_owned(),
        first_visit_in_task,
        left_granted_site,
        lookalike_of: browser_intent
            .get("lookalike_of")
            .and_then(Value::as_str)
            .map(str::to_owned),
        saved_secrets,
        first_secret_here,
        facts,
        provider_findings,
    };
    let mut card = browser_card(&request).ok()?;
    if let Some(label) = exact_step_label {
        card.always_allow_label = label;
    }
    if redacted {
        card.detail.input_length = None;
    }
    card.skips_browser_prompt = flag(crate::browser_own_gate::SKIPS_PROMPT_FIELD);
    if let Some(uploads) = uploads {
        card.detail.files = uploads.files;
        card.detail.more_files = uploads.more;
        card.detail.more_strict_files = uploads.more_strict;
    }
    serde_json::to_value(card).ok()
}

#[cfg(test)]
#[path = "approval_browser_card_tests.rs"]
mod tests;
