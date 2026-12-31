//! High-stakes step kinds (PRD B3, BPN-T042).
//!
//! A step kind names a browser step a site grant must not cover: paying, deleting, sending or
//! publishing, signing in, granting another app access, changing a security setting, or
//! installing software. Guard reads it from facts the call carries:
//!
//! - the element name the driver passes (`element`, `selector` or `label`), which the agent
//!   writes, so the card attributes it to the agent;
//! - the kinds of the fields a fill names (a card number, a security code);
//! - the address of the page the step acts on, for well-known consent and device-code screens.
//!
//! Guard has no copy of the page, so it cannot see a form's other fields when the agent submits
//! it; a payment form is caught by the fields the agent fills. Detection only tightens: a step
//! kind adds a review, never an allow, and a wrong guess costs one card, never a block.

use guard_contracts::{BrowserIntentV1, BrowserStepKindV1};
use serde_json::{Map, Value};

/// The risk category a high-stakes step adds. No site, category or server grant covers it.
pub const HIGH_STAKES_STEP_CATEGORY: &str = "browser_high_stakes_step";

/// The metadata key the relay names the open page under, for step detection only. The intent's
/// target, the risk facts and the saved-approval keys never read it, so a call that names no page
/// of its own keeps the target it had. The relay leaves it out for a call aimed at a frame, whose
/// address the page report does not name.
pub const STEP_PAGE_KEY: &str = "browser_step_page_url";

/// The page a step acts on: the call's own page, or the one the relay reports.
pub(crate) fn step_page<'a>(
    target: Option<&'a str>,
    metadata: &'a Map<String, Value>,
) -> Option<&'a str> {
    target.or_else(|| {
        metadata
            .get(STEP_PAGE_KEY)
            .and_then(Value::as_str)
            .filter(|page| !page.is_empty())
    })
}

/// The plain words for a step kind, as the reason text and the card use them.
pub fn step_kind_label(kind: BrowserStepKindV1) -> &'static str {
    match kind {
        BrowserStepKindV1::Pay => "paying",
        BrowserStepKindV1::Delete => "deleting",
        BrowserStepKindV1::Send => "sending or publishing",
        BrowserStepKindV1::SignIn => "signing in",
        BrowserStepKindV1::GrantAccess => "granting another app access",
        BrowserStepKindV1::SecuritySetting => "changing a security setting",
        BrowserStepKindV1::Install => "installing software",
    }
}

/// Arguments that hold the agent's own name for the element it acts on.
const ELEMENT_NAME_KEYS: [&str; 3] = ["element", "selector", "label"];
/// Longest element name Guard reads, in bytes. A longer one is cut at a character boundary.
const ELEMENT_NAME_MAX_BYTES: usize = 512;
/// Most fields of one fill Guard reads.
pub(crate) const FIELDS_MAX: usize = 64;
/// Interactions that only point at an element and never take a step on it.
pub(crate) const POINTING_OPERATIONS: [&str; 3] = ["hover", "focus", "scroll"];

/// Word sequences that name each kind, checked in this order: the first kind that matches wins.
/// A security-setting phrase comes before the plain delete and sign-in words it contains.
const PHRASES: &[(BrowserStepKindV1, &[&[&str]])] = &[
    (
        BrowserStepKindV1::Pay,
        &[
            &["pay"],
            &["buy"],
            &["purchase"],
            &["place", "order"],
            &["confirm", "order"],
            &["complete", "order"],
            &["subscribe"],
            &["donate"],
        ],
    ),
    (
        BrowserStepKindV1::GrantAccess,
        &[
            &["authorize"],
            &["authorise"],
            &["allow", "access"],
            &["grant", "access"],
            &["give", "access"],
        ],
    ),
    (
        BrowserStepKindV1::SecuritySetting,
        &[
            &["change", "password"],
            &["reset", "password"],
            &["update", "password"],
            &["new", "password"],
            &["two", "factor"],
            &["2fa"],
            // `2FA` splits at the capital, as camel case does.
            &["2", "fa"],
            &["mfa"],
            &["two", "step"],
            &["authenticator", "app"],
            &["recovery", "email"],
            &["recovery", "phone"],
            &["recovery", "codes"],
            &["backup", "codes"],
            &["security", "key"],
            &["add", "passkey"],
            &["create", "passkey"],
            &["remove", "passkey"],
            &["delete", "passkey"],
        ],
    ),
    (
        BrowserStepKindV1::Install,
        &[
            &["install"],
            &["add", "to", "chrome"],
            &["add", "to", "firefox"],
            &["add", "extension"],
        ],
    ),
    (
        BrowserStepKindV1::Delete,
        &[
            &["delete"],
            &["remove"],
            &["erase"],
            &["destroy"],
            &["permanently"],
            &["deactivate"],
            &["close", "account"],
            &["empty", "trash"],
        ],
    ),
    (
        BrowserStepKindV1::Send,
        &[&["send"], &["publish"], &["post"], &["tweet"], &["share"]],
    ),
    (
        BrowserStepKindV1::SignIn,
        &[
            &["sign", "in"],
            &["signin"],
            &["log", "in"],
            &["login"],
            &["log", "on"],
        ],
    ),
];

/// Path segments of well-known consent and device-code screens.
const CONSENT_SEGMENTS: [&str; 4] = ["authorize", "consent", "device", "activate"];
/// Query names a consent or device-code address carries.
const CONSENT_QUERY_NAMES: [&str; 2] = ["user_code", "response_type"];

/// Field names and kinds that hold payment details.
pub(crate) const PAYMENT_FIELD_WORDS: &[&[&str]] = &[
    &["card", "number"],
    &["cardnumber"],
    &["cc", "number"],
    &["credit", "card"],
    &["debit", "card"],
    &["cvc"],
    &["cvv"],
    &["csc"],
    &["security", "code"],
    &["expiry"],
    &["expiration", "date"],
    &["iban"],
];

/// The high-stakes step an interaction takes, from its arguments and the page it acts on.
/// `operation` is the driver's tool name, `argument` reads one top-level argument, and
/// `page_url` is the page the driver reports. Hovering, focusing and scrolling take no step.
pub fn browser_step_kind<'a>(
    intent: BrowserIntentV1,
    operation: &str,
    argument: impl Fn(&str) -> Option<&'a Value>,
    page_url: Option<&str>,
) -> Option<BrowserStepKindV1> {
    if crate::browser_page_tool::is_page_tool(operation) {
        return crate::browser_page_tool::strict_step(argument);
    }
    let operation = operation.to_ascii_lowercase();
    if intent != BrowserIntentV1::Interact
        || POINTING_OPERATIONS
            .iter()
            .any(|pointing| operation.contains(pointing))
    {
        return None;
    }
    if fields_hold_payment(argument("fields")) {
        return Some(BrowserStepKindV1::Pay);
    }
    let named = ELEMENT_NAME_KEYS
        .iter()
        .filter_map(|key| argument(key).and_then(Value::as_str))
        .find_map(name_step_kind);
    if named.is_some() {
        return named;
    }
    if ELEMENT_NAME_KEYS
        .iter()
        .filter_map(|key| argument(key).and_then(Value::as_str))
        .any(|name| words_match(&words(name), PAYMENT_FIELD_WORDS))
    {
        return Some(BrowserStepKindV1::Pay);
    }
    page_url
        .filter(|url| consent_address(url))
        .map(|_| BrowserStepKindV1::GrantAccess)
}

/// The kind an element name names, if any.
pub fn name_step_kind(name: &str) -> Option<BrowserStepKindV1> {
    let words = words(name);
    PHRASES
        .iter()
        .find(|(_, phrases)| words_match(&words, phrases))
        .map(|(kind, _)| *kind)
}

/// Whether any part of a text of any length names a step that is not a sign-in, also next to the
/// words of one.
pub fn text_names_other_step(text: &str) -> bool {
    let words = split_words(text);
    PHRASES
        .iter()
        .any(|(kind, phrases)| *kind != BrowserStepKindV1::SignIn && words_match(&words, phrases))
}

/// Most words a task may put between two words of a phrase, as in "place an express order".
const TASK_GAP_WORDS: usize = 3;

/// The step free text of any length names, read as [`text_names_step`] reads it.
pub(crate) fn text_step_kind(text: &str) -> Option<BrowserStepKindV1> {
    let words = split_words(text);
    let named = |phrases: &[&[&str]]| phrases.iter().any(|phrase| words_near(&words, phrase));
    if named(PAYMENT_FIELD_WORDS) {
        return Some(BrowserStepKindV1::Pay);
    }
    PHRASES
        .iter()
        .find(|(_, phrases)| named(phrases))
        .map(|(kind, _)| *kind)
}

/// Whether free text of any length, such as a task handed to another agent, names a high-stakes
/// step or a payment field. A task is a sentence, so a phrase counts with a few words inside it.
pub fn text_names_step(text: &str) -> bool {
    text_step_kind(text).is_some()
}

/// Whether `phrase` appears in order in `words`, each word close behind the one before it.
fn words_near(words: &[String], phrase: &[&str]) -> bool {
    let Some((first, rest)) = phrase.split_first() else {
        return false;
    };
    (0..words.len())
        .filter(|at| words[*at] == *first)
        .any(|at| {
            let mut next = at + 1;
            rest.iter().all(|part| {
                let near = words.iter().skip(next).take(TASK_GAP_WORDS + 1);
                match near.into_iter().position(|word| word == part) {
                    Some(gap) => {
                        next += gap + 1;
                        true
                    }
                    None => false,
                }
            })
        })
}

/// Whether a fill's field list names a payment field by its name or kind.
fn fields_hold_payment(fields: Option<&Value>) -> bool {
    let Some(Value::Array(fields)) = fields else {
        return false;
    };
    fields.iter().take(FIELDS_MAX).any(|field| {
        ["name", "type", "element", "label"]
            .iter()
            .filter_map(|key| field.get(key).and_then(Value::as_str))
            .any(|text| words_match(&words(text), PAYMENT_FIELD_WORDS))
    })
}

/// Whether the address is a well-known consent or device-code screen.
fn consent_address(url: &str) -> bool {
    let Ok(parsed) = url::Url::parse(url) else {
        return false;
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return false;
    }
    let segment = parsed.path_segments().is_some_and(|mut segments| {
        segments.any(|segment| {
            let segment = segment.to_ascii_lowercase();
            CONSENT_SEGMENTS.contains(&segment.as_str())
        })
    });
    let query = parsed
        .query_pairs()
        .any(|(name, _)| CONSENT_QUERY_NAMES.contains(&name.as_ref()));
    segment || query
}

/// Lowercase ASCII words, split on anything that is not a letter or digit, with camel case
/// split too (`deleteButton` is `delete button`).
pub(crate) fn words(text: &str) -> Vec<String> {
    let mut end = text.len().min(ELEMENT_NAME_MAX_BYTES);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    split_words(&text[..end])
}

fn split_words(text: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut previous_lower = false;
    for character in text.chars() {
        if character.is_ascii_alphanumeric() {
            if character.is_ascii_uppercase() && previous_lower && !current.is_empty() {
                words.push(std::mem::take(&mut current));
            }
            previous_lower = character.is_ascii_lowercase() || character.is_ascii_digit();
            current.push(character.to_ascii_lowercase());
        } else {
            previous_lower = false;
            if !current.is_empty() {
                words.push(std::mem::take(&mut current));
            }
        }
    }
    if !current.is_empty() {
        words.push(current);
    }
    words
}

/// Whether any phrase appears as consecutive words.
pub(crate) fn words_match(words: &[String], phrases: &[&[&str]]) -> bool {
    phrases.iter().any(|phrase| {
        words.windows(phrase.len()).any(|window| {
            window
                .iter()
                .zip(phrase.iter())
                .all(|(word, part)| word == part)
        })
    })
}

#[cfg(test)]
#[path = "browser_step_kind_tests.rs"]
mod tests;
