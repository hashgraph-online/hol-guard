//! The words around `token` in a file or directory name that say it is not
//! an access credential: a design system's style values (`color-tokens`) and
//! a language model's usage accounting (`token-burn`, `token-usage`). Any
//! explicit credential word in the name keeps the review either way.

use super::EXTERNAL_SENSITIVE_PARTS;

/// Whether the `token` or `tokens` marker at `at` names something other than
/// a credential: a design value or model usage.
pub(crate) fn non_credential_token(words: &[&str], at: usize) -> bool {
    design_system_token(words, at) || model_usage_token(words, at)
}

/// Whether the `-`, `.` or `_` separated words of `name` carry any credential
/// context. Callers pass the whole file name so a credential word in the
/// extension (`token-usage.session`, `token-usage.kubeconfig`) keeps the
/// review the stem alone would drop.
pub(crate) fn credential_qualified(name: &str) -> bool {
    let words: Vec<&str> = name.split(['-', '.', '_']).collect();
    credential_context(&words)
}

/// Whether any word is a credential qualifier or another sensitive name, or
/// two adjacent words spell a compound sensitive name. Splitting on `_` and
/// `-` breaks `id_rsa` and `private-key` apart, and a leading dot is dropped
/// from `.netrc`, so each of those forms is rebuilt before it is compared.
fn credential_context(words: &[&str]) -> bool {
    let sensitive = |name: &str| {
        !matches!(name, "token" | "tokens") && EXTERNAL_SENSITIVE_PARTS.contains(&name)
    };
    words.iter().any(|word| {
        CREDENTIAL_TOKEN_QUALIFIERS.contains(word)
            || sensitive(word)
            || sensitive(&format!(".{word}"))
    }) || words.windows(2).any(|pair| {
        sensitive(&format!("{}_{}", pair[0], pair[1]))
            || sensitive(&format!("{}-{}", pair[0], pair[1]))
            || sensitive(&format!(".{}-{}", pair[0], pair[1]))
    })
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
        && !credential_context(words)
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
        && !credential_context(words)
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
