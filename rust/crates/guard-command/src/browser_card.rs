//! Native approval card projection (BP-T045, PRD 5.8 items 1 to 5 and 7).
//!
//! Every approval surface renders this card instead of inferring meaning from
//! tool names. It is built only from a validated `BrowserActionV2`, so it never
//! carries typed text: an input shows its kind, its length and whether it is
//! masked. The input preview class comes from the native secret scanner that
//! filled the action.
//!
//! The card always offers Allow once, Always allow and Deny (approval
//! invariant). Site and session grants join the choices once their grant
//! targets exist; a choice that cannot run is never shown.

use std::borrow::Cow;

use guard_contracts::{
    provider_id_is_valid, BrowserActionV2, BrowserCardChoiceV1, BrowserCardDetailV1,
    BrowserCardProviderFindingV1, BrowserCardRequestV1, BrowserCardSecretV1, BrowserCardSiteV1,
    BrowserCardStepV1, BrowserCardV1, BrowserInputPreviewClassV1, BrowserSensitiveSurfaceV1,
    BrowserVerbV1, ProviderVerdictV1, BROWSER_CARD_MAX_REASON_LABELS, PROVIDER_CARD_MAX_ROWS,
};

use crate::browser_card_site;
use crate::browser_permission::grant_phrase;
use crate::browser_sign_in_state::sign_in_phrase;

const AGENT_MAX_CHARS: usize = 48;
const FALLBACK_AGENT: &str = "The agent";

/// Control characters, and the Unicode format characters that reorder or hide
/// text (bidi overrides and isolates, zero-width marks, the byte-order mark).
fn is_unsafe_display_char(character: char) -> bool {
    character.is_control()
        || matches!(
            character,
            '\u{00AD}'
                | '\u{061C}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

fn agent_name(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|character| {
            if is_unsafe_display_char(character) {
                ' '
            } else {
                character
            }
        })
        .collect();
    let words = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    let name: String = words.chars().take(AGENT_MAX_CHARS).collect();
    if name.is_empty() {
        FALLBACK_AGENT.to_owned()
    } else {
        name
    }
}

/// The origin the card shows: any userinfo (`user:password@`) is dropped, and an
/// origin with whitespace or unsafe display characters is not shown at all.
fn display_origin(origin: &str) -> Option<String> {
    // A browser reads `\` as a path separator, so `https://evil.test\@shop.test` opens
    // evil.test; stripping userinfo past it would name the wrong site. Show none instead.
    if origin.chars().any(|character| {
        character == '\\' || character.is_whitespace() || is_unsafe_display_char(character)
    }) {
        return None;
    }
    let (scheme, rest) = match origin.split_once("://") {
        Some((scheme, rest)) => (Some(scheme), rest),
        None => (None, origin),
    };
    let authority_end = rest.find(['/', '\\', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(authority_end);
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    if host.is_empty() {
        return None;
    }
    Some(match scheme {
        Some(scheme) => format!("{scheme}://{host}{tail}"),
        None => format!("{host}{tail}"),
    })
}

/// The host and port of a display origin, as the headline names the site.
fn site_label(origin: &str) -> Option<String> {
    let host = origin.split_once("://").map_or(origin, |(_, rest)| rest);
    let host = host.trim_end_matches('/');
    (!host.is_empty()).then(|| host.to_owned())
}

/// The headline verb phrase. Navigation names the site as its object; every
/// other verb takes "on <site>".
pub(crate) fn verb_phrase(verb: BrowserVerbV1) -> &'static str {
    use BrowserVerbV1::*;
    match verb {
        Navigate => "open",
        Read => "read the page",
        Click => "click on the page",
        Type => "type into a form",
        Key => "press keys",
        Select => "choose an option",
        Scroll => "scroll the page",
        Screenshot => "take a screenshot",
        Upload => "upload a file",
        Download => "download a file",
        Evaluate => "run a script",
        CookieRead => "read cookies",
        CookieWrite => "change cookies",
        StorageRead => "read site storage",
        StorageWrite => "change site storage",
        Intercept => "intercept network traffic",
        Permission => "change site permissions",
        TabControl => "manage browser tabs",
        Attach => "attach to a browser",
        ExtensionManage => "change browser extensions",
        ProfileManage => "switch browser accounts",
        AuthenticatorManage => "use passkeys or security keys",
        AppInstall => "install an app",
        Record => "record the browser",
        Emulate => "imitate another device or place",
        Delegate => "give another agent browser work",
        DelegateRead => "have another agent read pages",
        Other => "control the browser",
    }
}

/// The phrase for one action. A sign-in header tool is typed `CookieRead` and carries the
/// auth-headers surface (PRD B1). That surface can also come from a schema property name alone,
/// so the card names both and never drops the cookie warning.
fn action_phrase(request: &BrowserCardRequestV1) -> Cow<'static, str> {
    if let Some(file) = &request.facts.sign_in_file {
        return Cow::Borrowed(sign_in_phrase(file.direction));
    }
    if !request.facts.permissions.is_empty() {
        return Cow::Owned(grant_phrase(&request.facts.permissions));
    }
    if request.facts.page_tool.is_some() {
        return Cow::Borrowed(crate::browser_card_page_tool::PHRASE);
    }
    Cow::Borrowed(verb_or_secret_phrase(&request.action))
}

/// The headline phrase for a tool that reads cookies and sign-in headers.
pub(crate) const COOKIES_OR_HEADERS: &str = "read cookies or sign-in headers";

fn verb_or_secret_phrase(action: &BrowserActionV2) -> &'static str {
    let headers = action
        .sensitive_surface_flags
        .contains(&BrowserSensitiveSurfaceV1::AuthHeaders);
    if action.verb == BrowserVerbV1::CookieRead && headers {
        return COOKIES_OR_HEADERS;
    }
    if let Some(kind) = action.secret_kind {
        return crate::browser_card_text::secret_phrase(kind);
    }
    verb_phrase(action.verb)
}

pub(crate) fn headline(
    agent: &str,
    verb: BrowserVerbV1,
    phrase: &str,
    site: Option<&str>,
) -> String {
    match (verb, site) {
        (BrowserVerbV1::Navigate, Some(site)) if phrase == verb_phrase(verb) => {
            format!("{agent} wants to open {site}")
        }
        (BrowserVerbV1::Navigate, None) if phrase == verb_phrase(verb) => {
            format!("{agent} wants to open a page")
        }
        (_, Some(site)) => format!("{agent} wants to {phrase} on {site}"),
        (_, None) => format!("{agent} wants to {phrase} in the browser"),
    }
}

/// The high-stakes step, with the name the agent gave the element (BPN-T044). The name is the
/// agent's description, so surfaces attribute it to the agent. Characters that reorder or hide
/// text are dropped, so the quoted name reads the way the agent wrote it.
fn step(action: &BrowserActionV2) -> Option<BrowserCardStepV1> {
    action.step_kind.map(|kind| BrowserCardStepV1 {
        kind,
        agent_named: action
            .element
            .as_ref()
            .and_then(|element| display_name(element.name_preview.as_deref()?)),
    })
}

/// An element name without the characters that reorder or hide text, or none when nothing is left.
pub fn display_name(name: &str) -> Option<String> {
    let shown: String = name
        .chars()
        .filter(|character| !is_unsafe_display_char(*character))
        .collect();
    (!shown.trim().is_empty()).then_some(shown)
}

fn detail(request: &BrowserCardRequestV1) -> BrowserCardDetailV1 {
    let action = &request.action;
    let element = action.element.as_ref();
    let sensitive_element = action.secret_kind.is_some()
        || element.is_some_and(|element| element.is_password || element.is_payment);
    let input = action.input.as_ref();
    BrowserCardDetailV1 {
        element_preview: element.and_then(|element| display_name(element.name_preview.as_deref()?)),
        input_kind: input.map(|input| input.kind),
        input_length: input.map(|input| input.length),
        input_masked: input.is_some_and(|input| {
            sensitive_element
                || matches!(
                    input.preview_class,
                    BrowserInputPreviewClassV1::LooksLikeSecret
                        | BrowserInputPreviewClassV1::LooksLikePayment
                )
        }),
        files: Vec::new(),
        more_files: 0,
        more_strict_files: 0,
        facts: request.facts.clone(),
    }
}

/// The strength a row sorts by: a stale or missing answer counts as `unknown`.
fn row_strength(row: &BrowserCardProviderFindingV1) -> u8 {
    if row.state.is_fresh() {
        row.verdict.strength()
    } else {
        ProviderVerdictV1::Unknown.strength()
    }
}

/// The card's provider rows and how many are folded into "N more" (PRD 6.12, BP-T178).
///
/// Rows sort by verdict, strongest first, then verified publishers, then provider id, the order
/// `guard_provider_integrations::compose` defines. A stale or missing answer counts as `unknown`.
/// Placement never orders: neither a paid listing nor the order answers arrived in moves a row.
/// The first [`PROVIDER_CARD_MAX_ROWS`] are shown. A provider can answer more than one capability,
/// so the count is the providers whose every row was folded, not the folded rows. A row with a
/// malformed provider id is dropped and extra reason labels are cut.
pub fn ordered_findings(
    findings: &[BrowserCardProviderFindingV1],
) -> (Vec<BrowserCardProviderFindingV1>, usize) {
    let mut rows: Vec<BrowserCardProviderFindingV1> = findings
        .iter()
        .filter(|row| provider_id_is_valid(&row.provider_id))
        .cloned()
        .map(|mut row| {
            row.reason_labels.truncate(BROWSER_CARD_MAX_REASON_LABELS);
            row
        })
        .collect();
    rows.sort_by(|left, right| {
        row_strength(right)
            .cmp(&row_strength(left))
            .then_with(|| right.publisher_verified.cmp(&left.publisher_verified))
            .then_with(|| left.provider_id.cmp(&right.provider_id))
            .then_with(|| right.state.is_fresh().cmp(&left.state.is_fresh()))
            .then_with(|| right.verdict.strength().cmp(&left.verdict.strength()))
    });
    let folded = rows.split_off(rows.len().min(PROVIDER_CARD_MAX_ROWS));
    let mut hidden: Vec<&str> = folded
        .iter()
        .map(|row| row.provider_id.as_str())
        .filter(|id| !rows.iter().any(|shown| shown.provider_id == *id))
        .collect();
    hidden.sort_unstable();
    hidden.dedup();
    let more = hidden.len();
    (rows, more)
}

/// Builds the approval card for one projected action.
pub fn browser_card(request: &BrowserCardRequestV1) -> Result<BrowserCardV1, &'static str> {
    let action = &request.action;
    action.validate_shape().map_err(|error| error.code())?;
    let agent = agent_name(&request.agent);
    let origin = action.target.origin.as_deref().and_then(display_origin);
    let site = origin.as_deref().and_then(site_label);
    let host = origin.as_deref().and_then(browser_card_site::origin_host);
    let mut address_flags = origin
        .as_deref()
        .map(browser_card_site::origin_address_flags)
        .unwrap_or_default();
    // Direction controls and sign-in details were removed from the address; name them instead.
    for flag in &action.target.address_flags {
        if !address_flags.contains(flag) {
            address_flags.push(*flag);
        }
    }
    let looks_like = request.lookalike_of.clone().or_else(|| {
        origin
            .as_deref()
            .and_then(browser_card_site::origin_looks_like)
    });
    let mut risk_chips = Vec::with_capacity(action.sensitive_surface_flags.len());
    for flag in &action.sensitive_surface_flags {
        if !risk_chips.contains(flag) {
            risk_chips.push(*flag);
        }
    }
    let (provider_findings, more_provider_findings) = ordered_findings(&request.provider_findings);
    let phrase = action_phrase(request);
    // A sign-in file holds more than one site's sign-ins, so the headline names none.
    let phrase_site = match request.facts.sign_in_file {
        Some(_) => None,
        None => site.as_deref(),
    };
    let page_tool = crate::browser_card_page_tool::texts(request, site.as_deref());
    let mut if_you_allow = crate::browser_card_text::if_you_allow(
        action.verb,
        action.step_kind,
        action.secret_kind,
        &risk_chips,
        site.as_deref(),
        &phrase,
    );
    let mut always_allow_label = crate::browser_card_text::always_allow_label(
        action.verb,
        action.step_kind,
        action.secret_kind,
        &risk_chips,
        site.as_deref(),
    );
    if let Some(texts) = page_tool {
        (if_you_allow, always_allow_label) = texts;
    }
    let card = BrowserCardV1 {
        headline: headline(&agent, action.verb, &phrase, phrase_site),
        verb: action.verb,
        site: BrowserCardSiteV1 {
            origin: origin.clone(),
            first_visit_in_task: request.first_visit_in_task,
            left_granted_site: request.left_granted_site,
            registrable_domain: host
                .as_deref()
                .and_then(browser_card_site::registrable_domain),
            address_flags,
            looks_like,
            address_class: action.target.address_class,
            address: origin.as_deref().and_then(|shown| {
                action
                    .target
                    .url_redacted
                    .as_deref()
                    .and_then(|url| crate::browser_address::card_address(shown, url))
            }),
        },
        profile_line: action.session.profile_mode.into(),
        detail: detail(request),
        risk_chips,
        provider_findings,
        more_provider_findings,
        choices: vec![
            BrowserCardChoiceV1::AllowOnce,
            BrowserCardChoiceV1::AlwaysAllow,
            BrowserCardChoiceV1::Deny,
        ],
        steps: Vec::new(),
        step: step(action),
        secret: action.secret_kind.map(|kind| BrowserCardSecretV1 {
            kind,
            saved: request.saved_secrets.clone(),
            // Without a site there is nothing to be first on.
            first_here: request.first_secret_here && origin.is_some(),
        }),
        if_you_allow,
        always_allow_label,
        user_request: None,
        skips_browser_prompt: false,
        runs_at: crate::browser_first_party_drivers::first_party_cloud_provider(&action.driver.id)
            .map(str::to_owned),
        site_unseen: match action.target.origin {
            Some(_) => None,
            None => crate::browser_card_text::site_unseen(action.verb).map(str::to_owned),
        },
    };
    debug_assert!(card.keeps_approval_invariant());
    Ok(card)
}

#[cfg(test)]
#[path = "browser_card_tests.rs"]
mod tests;
