//! The words around `token` in a file or directory name that say it is not
//! an access credential: a design system's style values (`color-tokens`) and
//! a language model's usage accounting (`token-burn`, `token-usage`). Any
//! explicit credential word in the name keeps the review either way.

/// Whether the `token` or `tokens` marker at `at` names something other than
/// a credential: a design value or model usage.
pub(crate) fn non_credential_token(words: &[&str], at: usize) -> bool {
    design_system_token(words, at) || model_usage_token(words, at)
}

/// Whether any `-`, `.` or `_` separated word of `name` is a credential
/// qualifier. Callers pass the whole file name so a qualifier in the
/// extension (`token-usage.session`) keeps the review the stem alone would
/// drop.
pub(crate) fn credential_qualified(name: &str) -> bool {
    name.split(['-', '.', '_'])
        .any(|word| CREDENTIAL_TOKEN_QUALIFIERS.contains(&word))
}

/// Clear a token marker when the word right after it measures model usage:
/// `guard-token-burn-takeaway`, `agent-token-usage`, `tokens-budget`. Those
/// count the text units a language model reads and writes. A credential
/// qualifier anywhere in the name keeps the review, so `api-token-usage` and
/// `github-token-budget` stay sensitive.
fn model_usage_token(words: &[&str], at: usize) -> bool {
    words
        .get(at + 1)
        .is_some_and(|next| MODEL_USAGE_WORDS.contains(next))
        && !words
            .iter()
            .any(|word| CREDENTIAL_TOKEN_QUALIFIERS.contains(word))
}

/// Words that measure how much model text a task read, wrote or paid for.
const MODEL_USAGE_WORDS: &[&str] = &[
    "budget", "budgets", "burn", "cost", "costs", "count", "counts", "savings", "spend", "usage",
];

/// Clear a token marker only when the immediately preceding word names a
/// design value. A design word elsewhere cannot clear an API or vendor token:
/// `brand-github-token` and `style_api_token` stay sensitive. Singular
/// `theme-token` and `brand-token` may be access credentials, so they do not
/// receive the design-document exception.
fn design_system_token(words: &[&str], at: usize) -> bool {
    let Some(previous) = at.checked_sub(1).and_then(|index| words.get(index)) else {
        return false;
    };
    DESIGN_SYSTEM_WORDS.contains(previous)
        && !(words[at] == "token" && matches!(*previous, "brand" | "brands" | "theme" | "themes"))
        && !words
            .iter()
            .any(|word| CREDENTIAL_TOKEN_QUALIFIERS.contains(word))
}

/// Parts of a design system a token file is named for.
const DESIGN_SYSTEM_WORDS: &[&str] = &[
    "brand",
    "brands",
    "color",
    "colors",
    "colour",
    "colours",
    "design",
    "designs",
    "palette",
    "palettes",
    "spacing",
    "style",
    "styles",
    "theme",
    "themes",
    "typography",
    "typographies",
];

/// Explicit credential context overrides an otherwise adjacent design word.
const CREDENTIAL_TOKEN_QUALIFIERS: &[&str] = &[
    "access",
    "api",
    "auth",
    "authorization",
    "aws",
    "bearer",
    "credential",
    "credentials",
    "github",
    "gitlab",
    "key",
    "login",
    "npm",
    "oauth",
    "passwd",
    "password",
    "private",
    "refresh",
    "secret",
    "secrets",
    "service",
    "session",
    "shopify",
    "slack",
    "stripe",
];
