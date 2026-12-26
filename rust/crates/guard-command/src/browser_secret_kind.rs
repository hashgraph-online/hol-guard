//! The kind of secret a browser step moves (PRD B4, C8 and N4, BPN-T075 and BPN-T076).
//!
//! Guard reads it from facts the call carries:
//!
//! - the names the agent gives the fields it types into, alone or in a form's field list;
//! - typed text that has the shape of a card number;
//! - a placeholder for a saved secret, which only ever goes into a password field;
//! - sign-in details inside an address, or the protocol command that answers an address-bar
//!   sign-in prompt.
//!
//! A tool that passes no field names, only references, says nothing about the field, so Guard sees
//! a secret there only by the typed text. The kind never holds the text. Detection only tightens:
//! it adds a review or names the secret on the card, never an allow.

use guard_contracts::{BrowserIntentV1, BrowserSecretKindV1, BrowserSiteAddressFlagV1};
use serde_json::Value;

use crate::browser_action_target::looks_like_card_number;
use crate::browser_step_kind::{words, words_match, PAYMENT_FIELD_WORDS, POINTING_OPERATIONS};

/// The risk category typing a secret adds. No site, category or server grant covers it.
pub const TYPED_SECRET_CATEGORY: &str = "browser_typed_secret";
/// How a placeholder for a saved secret starts (BPN-T074).
pub const SAVED_SECRET_PREFIX: &str = "{{guard:";

/// Arguments that hold the text a tool types.
const TEXT_KEYS: [&str; 3] = ["text", "value", "values"];
/// Arguments that hold a form's fields.
const FORM_KEYS: [&str; 2] = ["fields", "elements"];
/// Arguments that name the field a tool types into, alone or inside a form's field list.
const NAME_KEYS: [&str; 5] = ["element", "selector", "label", "name", "type"];

const ONE_TIME_CODE_WORDS: &[&[&str]] = &[
    &["one", "time", "code"],
    &["one", "time", "password"],
    &["one", "time", "passcode"],
    &["otp"],
    &["totp"],
    &["verification", "code"],
    &["authentication", "code"],
    &["authenticator", "code"],
    &["two", "factor", "code"],
    &["2fa", "code"],
    // `2FA` splits at the capital, as camel case does.
    &["2", "fa", "code"],
    &["mfa", "code"],
    &["sms", "code"],
    &["backup", "code"],
    &["recovery", "code"],
];

const PASSWORD_WORDS: &[&[&str]] = &[
    &["password"],
    &["passwd"],
    &["passcode"],
    &["passphrase"],
    &["pass", "phrase"],
];

/// Whether the kind is one the agent types into a page. Sign-in details in an address keep the
/// special-address category instead.
pub(crate) fn is_typed(kind: BrowserSecretKindV1) -> bool {
    kind != BrowserSecretKindV1::SignInDetails
}

/// The plain words for a kind, as the reason text and the card use them.
pub fn secret_kind_label(kind: BrowserSecretKindV1) -> &'static str {
    match kind {
        BrowserSecretKindV1::Password => "a password",
        BrowserSecretKindV1::OneTimeCode => "a one-time code",
        BrowserSecretKindV1::Payment => "payment details",
        BrowserSecretKindV1::SignInDetails => "sign-in details",
    }
}

/// The secret a driver tool's call moves. `operation` is the tool name, `argument` reads one
/// top-level argument, and `url` is the address the call itself names. A form that asks for more
/// than one kind reports payment details first, then a one-time code. Every field is read, however
/// long the form: a secret left out here would be typed without its own card.
pub fn browser_secret_kind<'a>(
    intent: BrowserIntentV1,
    operation: &str,
    argument: impl Fn(&str) -> Option<&'a Value>,
    url: Option<&str>,
) -> Option<BrowserSecretKindV1> {
    if url.is_some_and(address_signs_in) {
        return Some(BrowserSecretKindV1::SignInDetails);
    }
    let kinds = typed_kinds(intent, operation, argument);
    [
        BrowserSecretKindV1::Payment,
        BrowserSecretKindV1::OneTimeCode,
        BrowserSecretKindV1::Password,
    ]
    .into_iter()
    .find(|kind| kinds.contains(kind))
}

/// Whether a call types into a password field, also when the same form holds payment details or a
/// one-time code that [`browser_secret_kind`] reports first.
pub fn types_into_password_field<'a>(
    intent: BrowserIntentV1,
    operation: &str,
    argument: impl Fn(&str) -> Option<&'a Value>,
) -> bool {
    typed_kinds(intent, operation, argument).contains(&BrowserSecretKindV1::Password)
}

/// Every kind of secret the fields of one typing call name or hold.
fn typed_kinds<'a>(
    intent: BrowserIntentV1,
    operation: &str,
    argument: impl Fn(&str) -> Option<&'a Value>,
) -> Vec<BrowserSecretKindV1> {
    let operation = operation.to_ascii_lowercase();
    if intent != BrowserIntentV1::Interact
        || POINTING_OPERATIONS
            .iter()
            .any(|pointing| operation.contains(pointing))
    {
        return Vec::new();
    }
    let mut kinds = Vec::new();
    if TEXT_KEYS.iter().any(|key| argument(key).is_some()) {
        kinds.extend(names_kinds(&argument));
        kinds.extend(TEXT_KEYS.iter().filter_map(|key| text_kind(argument(key)?)));
    }
    for field in FORM_KEYS
        .iter()
        .filter_map(|key| argument(key).and_then(Value::as_array))
        .flat_map(|fields| fields.iter())
    {
        kinds.extend(names_kinds(&|key: &str| field.get(key)));
        kinds.extend(
            TEXT_KEYS
                .iter()
                .filter_map(|key| text_kind(field.get(key)?)),
        );
    }
    kinds
}

/// The secret a protocol command moves: the answer to an address-bar sign-in prompt, or sign-in
/// details inside the address it opens.
pub(crate) fn protocol_secret_kind(method: &str, url: Option<&str>) -> Option<BrowserSecretKindV1> {
    (method == "Fetch.continueWithAuth" || url.is_some_and(address_signs_in))
        .then_some(BrowserSecretKindV1::SignInDetails)
}

fn address_signs_in(url: &str) -> bool {
    crate::browser_address::address_flags(url).contains(&BrowserSiteAddressFlagV1::SignInDetails)
}

/// Every kind the field's own names say. A one-time password is no password, so the words of a
/// one-time code are left out before a password is looked for.
fn names_kinds<'a>(read: &impl Fn(&str) -> Option<&'a Value>) -> Vec<BrowserSecretKindV1> {
    let named: Vec<Vec<String>> = NAME_KEYS
        .iter()
        .filter_map(|key| read(key).and_then(Value::as_str))
        .map(words)
        .collect();
    let any = |phrases| named.iter().any(|words| words_match(words, phrases));
    let mut kinds = Vec::new();
    if any(PAYMENT_FIELD_WORDS) {
        kinds.push(BrowserSecretKindV1::Payment);
    }
    if any(ONE_TIME_CODE_WORDS) {
        kinds.push(BrowserSecretKindV1::OneTimeCode);
    }
    if named
        .iter()
        .any(|words| words_match(&without_one_time_code(words), PASSWORD_WORDS))
    {
        kinds.push(BrowserSecretKindV1::Password);
    }
    kinds
}

/// `words` with each phrase that names a one-time code blanked, so no phrase joins across the gap.
fn without_one_time_code(words: &[String]) -> Vec<String> {
    let mut left = words.to_vec();
    for phrase in ONE_TIME_CODE_WORDS {
        for start in 0..words.len().saturating_sub(phrase.len() - 1) {
            let window = &words[start..start + phrase.len()];
            if window
                .iter()
                .zip(phrase.iter())
                .all(|(word, part)| word == part)
            {
                left[start..start + phrase.len()]
                    .iter_mut()
                    .for_each(String::clear);
            }
        }
    }
    left
}

/// The kind the typed text itself shows, if any.
fn text_kind(value: &Value) -> Option<BrowserSecretKindV1> {
    match value {
        Value::String(text) if looks_like_card_number(text) => Some(BrowserSecretKindV1::Payment),
        Value::String(text) if text.contains(SAVED_SECRET_PREFIX) => {
            Some(BrowserSecretKindV1::Password)
        }
        Value::Array(items) => items.iter().find_map(text_kind),
        _ => None,
    }
}

#[cfg(test)]
#[path = "browser_secret_kind_tests.rs"]
mod tests;
