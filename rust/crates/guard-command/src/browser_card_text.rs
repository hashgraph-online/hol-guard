//! The card's "If you allow" line and its scoped Always allow label (BPN-T050, PRD B8 and 11.1).
//!
//! Both are built from the same verb, step and site as the headline, so every surface that renders
//! the card says the same words. `card_text_problems` is the text lint every card variant must pass
//! (BPN-T051): a short headline, an "If you allow" line, and none of the banned jargon words.

use guard_contracts::{
    BrowserSecretKindV1, BrowserSensitiveSurfaceV1, BrowserStepKindV1, BrowserVerbV1,
};

/// The most words a headline may have (PRD 11.1 rule 1).
pub const HEADLINE_MAX_WORDS: usize = 12;

/// Words the card never shows (PRD 11.1 rule 7). The details drawer may use them.
pub const BANNED_CARD_WORDS: &[&str] = &[
    "origin",
    "profile",
    "cdp",
    "protocol",
    "session-site",
    "registrable",
    "mcp",
    "payload",
];

/// The short name of a high-stakes step, as "this one delete step" reads it.
fn step_word(kind: BrowserStepKindV1) -> &'static str {
    use BrowserStepKindV1::*;
    match kind {
        Pay => "payment",
        Delete => "delete",
        Send => "send",
        SignIn => "sign-in",
        GrantAccess => "access-granting",
        SecuritySetting => "security-setting",
        Install => "install",
    }
}

/// What an Always allow covers, as a plural noun: "clicks", "uploads", "scripts".
fn verb_noun(verb: BrowserVerbV1) -> &'static str {
    use BrowserVerbV1::*;
    match verb {
        Navigate => "opening pages",
        Read => "reading pages",
        Click => "clicks",
        Type => "typing",
        Key => "key presses",
        Select => "choosing options",
        Scroll => "scrolling",
        Screenshot => "screenshots",
        Upload => "uploads",
        Download => "downloads",
        Evaluate => "scripts",
        CookieRead => "reading cookies",
        CookieWrite => "cookie changes",
        StorageRead => "reading site storage",
        StorageWrite => "site storage changes",
        Intercept => "network interception",
        Permission => "site permission changes",
        TabControl => "tab changes",
        Attach => "attaching to the browser",
        ExtensionManage => "extension changes",
        ProfileManage => "browser account changes",
        AuthenticatorManage => "passkey use",
        AppInstall => "app installs",
        Record => "browser recording",
        Emulate => "imitating another device or place",
        Delegate => "handing work to other agents",
        DelegateRead => "asking other agents to read pages",
        Other => "this kind of step",
    }
}

/// The headline phrase for a step that moves a secret (PRD N4). The site follows it.
pub(crate) fn secret_phrase(kind: BrowserSecretKindV1) -> &'static str {
    match kind {
        BrowserSecretKindV1::Password => "type a password",
        BrowserSecretKindV1::OneTimeCode => "type a one-time code",
        BrowserSecretKindV1::Payment => "type payment details",
        BrowserSecretKindV1::SignInDetails => "use sign-in details",
    }
}

/// The secret a step moves: the kind the action carries, or a password when the tool's own
/// argument names say so.
fn moved_secret(
    verb: BrowserVerbV1,
    secret: Option<BrowserSecretKindV1>,
    chips: &[BrowserSensitiveSurfaceV1],
) -> Option<BrowserSecretKindV1> {
    secret.or_else(|| {
        (verb == BrowserVerbV1::Type && chips.contains(&BrowserSensitiveSurfaceV1::PasswordField))
            .then_some(BrowserSecretKindV1::Password)
    })
}

/// What an Always allow on a secret covers.
fn secret_noun(kind: BrowserSecretKindV1) -> &'static str {
    match kind {
        BrowserSecretKindV1::Password => "passwords",
        BrowserSecretKindV1::OneTimeCode => "one-time codes",
        BrowserSecretKindV1::Payment => "payment details",
        BrowserSecretKindV1::SignInDetails => "sign-in details",
    }
}

/// What the site receives when the step happens.
fn secret_sent(kind: BrowserSecretKindV1) -> &'static str {
    match kind {
        BrowserSecretKindV1::Password => "the password is sent",
        BrowserSecretKindV1::OneTimeCode => "the one-time code is sent",
        BrowserSecretKindV1::Payment => "the payment details are sent",
        BrowserSecretKindV1::SignInDetails => "the sign-in details are sent",
    }
}

fn reads_headers(verb: BrowserVerbV1, chips: &[BrowserSensitiveSurfaceV1]) -> bool {
    verb == BrowserVerbV1::CookieRead && chips.contains(&BrowserSensitiveSurfaceV1::AuthHeaders)
}

/// What Guard cannot see when a step that changes a page comes with no page (PRD D3). A driver
/// that works from screenshots sends a point on the screen, never the site under it.
pub(crate) fn site_unseen(verb: BrowserVerbV1) -> Option<&'static str> {
    match verb {
        BrowserVerbV1::Click => Some("Guard cannot see which site this click lands on"),
        BrowserVerbV1::Type | BrowserVerbV1::Key => {
            Some("Guard cannot see which site this typing goes to")
        }
        _ => None,
    }
}

/// The Always allow button. It names what the saved answer covers: this kind of step, with this
/// tool, on this site. A card with no site saves the exact step only.
pub fn always_allow_label(
    verb: BrowserVerbV1,
    step: Option<BrowserStepKindV1>,
    secret: Option<BrowserSecretKindV1>,
    chips: &[BrowserSensitiveSurfaceV1],
    site: Option<&str>,
) -> String {
    let Some(site) = site else {
        return "Always allow this step".to_owned();
    };
    let what = match (step, moved_secret(verb, secret, chips)) {
        (Some(kind), _) => format!("{} steps", step_word(kind)),
        (None, Some(kind)) => secret_noun(kind).to_owned(),
        (None, None) if reads_headers(verb, chips) => {
            "reading cookies and sign-in headers".to_owned()
        }
        (None, None) => verb_noun(verb).to_owned(),
    };
    format!("Always allow {what} on {site}")
}

/// The one line that says what happens next, and what Guard still checks later (PRD 11.1 rule 3).
pub fn if_you_allow(
    verb: BrowserVerbV1,
    step: Option<BrowserStepKindV1>,
    secret: Option<BrowserSecretKindV1>,
    chips: &[BrowserSensitiveSurfaceV1],
    site: Option<&str>,
    verb_phrase: &str,
) -> String {
    let place = site.unwrap_or("the page");
    if let Some(kind) = step {
        let word = step_word(kind);
        return format!(
            "If you allow: this one {word} step happens. Other {word} steps will ask again."
        );
    }
    if let Some(kind) = moved_secret(verb, secret, chips) {
        return format!(
            "If you allow: {} to {place}. Guard still checks each later step.",
            secret_sent(kind)
        );
    }
    let now = match verb {
        BrowserVerbV1::Navigate => "the browser opens this page".to_owned(),
        BrowserVerbV1::Upload => format!("the file is sent to {place}"),
        BrowserVerbV1::Download => "the file is saved to this computer".to_owned(),
        BrowserVerbV1::Evaluate => "the script runs on this page".to_owned(),
        _ => format!("the agent can {verb_phrase} this once"),
    };
    format!("If you allow: {now}. Guard still checks each later step.")
}

/// The words of a card text, lowercased, split on anything that is not a letter, digit or hyphen.
fn words(text: &str) -> impl Iterator<Item = String> + '_ {
    text.split(|c: char| !(c.is_alphanumeric() || c == '-'))
        .filter(|word| !word.is_empty())
        .map(str::to_lowercase)
}

/// Every rule a card's text breaks. Empty when the card passes the lint.
pub fn card_text_problems(headline: &str, if_you_allow: &str, always_label: &str) -> Vec<String> {
    let mut problems = Vec::new();
    let count = headline.split_whitespace().count();
    if count > HEADLINE_MAX_WORDS {
        problems.push(format!("headline has {count} words: {headline}"));
    }
    if !if_you_allow.starts_with("If you allow: ") {
        problems.push("missing the \"If you allow\" line".to_owned());
    }
    if !always_label.starts_with("Always allow ") {
        problems.push(format!("Always allow label is not scoped: {always_label}"));
    }
    for text in [headline, if_you_allow, always_label] {
        for word in words(text) {
            let banned = BANNED_CARD_WORDS
                .iter()
                .any(|ban| word == *ban || word.strip_suffix('s') == Some(ban));
            if banned {
                problems.push(format!("banned word \"{word}\" in: {text}"));
            }
        }
    }
    problems
}

#[cfg(test)]
#[path = "browser_card_text_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "browser_card_index_tests.rs"]
mod index_tests;
