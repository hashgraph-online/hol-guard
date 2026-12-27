//! An authentication status or error code under a credential-named key.
//!
//! Route handlers and their tests name the outcome of a failed sign-in with
//! the word the check is about: `errorToken = 'AUTH_REQUIRED'`,
//! `{ token: 'missing' }`, `secret: 'required'` or a default message such as
//! `'Authentication required'`. The assignment rule read the status as the
//! credential, so reading the route flagged it.
//!
//! A quoted value counts as a status only when every word in it comes from
//! the short vocabulary below (credential nouns, status words and a few joining
//! words) and at least one word is a status. A value with any other word,
//! digits, or more than [`MAX_WORDS`] words keeps its finding.

/// Most words a status value may have.
const MAX_WORDS: usize = 6;

/// Words that say what went wrong with a credential, or that it is fine.
const STATUSES: [&str; 37] = [
    "missing",
    "required",
    "invalid",
    "expired",
    "revoked",
    "unauthorized",
    "unauthenticated",
    "forbidden",
    "denied",
    "malformed",
    "mismatch",
    "mismatched",
    "rejected",
    "error",
    "failed",
    "failure",
    "unknown",
    "empty",
    "absent",
    "needed",
    "wrong",
    "bad",
    "incorrect",
    "locked",
    "disabled",
    "unavailable",
    "provided",
    "unverified",
    "verified",
    "insufficient",
    "exceeded",
    "valid",
    "present",
    "found",
    "configured",
    "unset",
    "ok",
];

/// Credential nouns a status names, and words that join a short message.
const OTHER_WORDS: [&str; 40] = [
    "auth",
    "authn",
    "authz",
    "authentication",
    "authorization",
    "token",
    "tokens",
    "secret",
    "secrets",
    "password",
    "passwords",
    "credential",
    "credentials",
    "key",
    "api",
    "access",
    "refresh",
    "bearer",
    "session",
    "admin",
    "login",
    "signin",
    "sign",
    "mfa",
    "otp",
    "header",
    "cookie",
    "csrf",
    "jwt",
    "oauth",
    "signature",
    "not",
    "no",
    "is",
    "are",
    "has",
    "was",
    "been",
    "or",
    "in",
];

/// Whether the quoted value of a credential assignment is a status or error
/// code made only of status vocabulary.
pub(crate) fn is_status_value(matched: &str) -> bool {
    let Some(index) = matched.find([':', '=']) else {
        return false;
    };
    let raw = matched[index + 1..].trim();
    let quoted = raw.len() >= 2
        && ((raw.starts_with('\'') && raw.ends_with('\''))
            || (raw.starts_with('"') && raw.ends_with('"')));
    if !quoted {
        return false;
    }
    let value = raw[1..raw.len() - 1].trim_end_matches(['.', '!']);
    let words: Vec<String> = value
        .split([' ', '_', '-', '.', ':'])
        .filter(|word| !word.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    !words.is_empty()
        && words.len() <= MAX_WORDS
        && words
            .iter()
            .all(|word| STATUSES.contains(&word.as_str()) || OTHER_WORDS.contains(&word.as_str()))
        && words.iter().any(|word| STATUSES.contains(&word.as_str()))
}

#[cfg(test)]
mod tests {
    use crate::scan_text;

    fn flagged(text: &str) -> bool {
        [false, true].into_iter().any(|local| {
            scan_text(text, local, true, crate::MAX_SCAN_BYTES, None)
                .matches
                .iter()
                .any(|found| found.classifier == "credential-assignment")
        })
    }

    #[test]
    fn an_auth_status_under_a_credential_name_is_not_a_credential() {
        for text in [
            "route.ts-30-  const errorToken = 'AUTH_REQUIRED';\n",
            "route.ts-30-      { error: { code: 'unauthorized', token: 'missing' } },\n",
            "route.ts-31-    secret: 'required',\n",
            "  throw new HttpError(401, { code: 'invalid_credentials', password: 'Authentication required' });\n",
            "export const tokenStatus = { refreshToken: \"expired\" };\n",
            "    apiKey: 'API_KEY_INVALID',\n",
            "  sessionToken: 'not-provided',\n",
            "credentials: \"Credentials are missing.\"\n",
        ] {
            assert!(!flagged(text), "{text}");
        }
    }

    #[test]
    fn any_other_word_or_a_digit_keeps_the_finding() {
        let generated = ["Kq7v", "R2mX", "9pL4", "wT8z"].concat();
        let generated = format!("  apiKey: '{generated}',\n");
        let joined = format!("  token: '{}',\n", ["missing", "hunter2"].join("-"));
        let key = ["Kq7v", "R2mX", "9pL4", "wT8z"].concat();
        let joined_after = format!("  const password = 'required' + '{key}';\n");
        let joined_below = format!("  const password = 'required' +\n    '{key}';\n");
        for text in [
            generated.as_str(),
            "  const errorToken = 'AUTH_REQUIRED_7f3a';\n",
            joined.as_str(),
            "  secret: 'required correct horse battery staple',\n",
            "  password: 'invalid invalid invalid invalid invalid invalid invalid',\n",
            "  token: 'auth-token',\n",
            "  TOKEN=missing\n",
            joined_after.as_str(),
            joined_below.as_str(),
        ] {
            assert!(flagged(text), "{text}");
        }
    }
}
