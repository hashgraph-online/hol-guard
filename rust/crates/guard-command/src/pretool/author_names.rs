//! Whether a variable or setting name carries a credential marker.
//!
//! The markers are matched anywhere in an upper-case name, and the sign-in
//! marker `AUTH` is how `AUTHOR` starts. `author=$(git config user.name)`
//! therefore failed the evaluation with no approval to give, while the same
//! line with `who=` ran.

/// `marker` occurs in `upper` as more than the start of the word `AUTHOR`.
/// Any other occurrence counts, so `AUTHORIZATION`, `OAUTH_AUTHOR` and
/// `AUTHOR_TOKEN` keep the mark they carry.
pub(crate) fn carries_marker(upper: &str, marker: &str) -> bool {
    upper
        .match_indices(marker)
        .any(|(start, _)| marker != "AUTH" || !author_word(&upper[start..]))
}

/// The text starts with `AUTHOR` or `AUTHORS` as a word of its own, or as the
/// first word of a joined spelling such as `authorEmail`. A longer word that
/// only begins the same way (`AUTHORITY`, `AUTHORIZED`, `AUTHORG`) is not it.
fn author_word(text: &str) -> bool {
    let Some(rest) = text.strip_prefix("AUTHOR") else {
        return false;
    };
    let rest = rest.strip_prefix('S').unwrap_or(rest);
    rest.is_empty()
        || rest.starts_with(|next: char| next == '_' || next.is_ascii_digit())
        || ["COUNT", "DATE", "EMAIL", "LINE", "LIST", "LOG", "NAME"]
            .iter()
            .any(|word| rest.starts_with(word))
}

#[cfg(test)]
mod tests {
    use super::carries_marker;

    #[test]
    fn an_author_is_not_a_sign_in_name() {
        for name in [
            "AUTHOR",
            "AUTHORS",
            "AUTHOR_EMAIL",
            "COMMIT_AUTHOR",
            "AUTHORS_FILE",
            "AUTHOR2",
            "AUTHOREMAIL",
            "COAUTHOR",
        ] {
            assert!(!carries_marker(name, "AUTH"), "{name}");
        }
    }

    #[test]
    fn every_other_sign_in_name_keeps_its_mark() {
        for name in [
            "AUTH",
            "OAUTH",
            "AUTH_HEADER",
            "AUTHORIZATION",
            "AUTHORISATION",
            "AUTHORITY",
            "AUTHORIZED_KEYS",
            "OAUTHORG",
            "AUTHOR_AUTH",
            "OAUTH_AUTHOR",
        ] {
            assert!(carries_marker(name, "AUTH"), "{name}");
        }
        assert!(carries_marker("AUTHOR_TOKEN", "TOKEN"));
        assert!(carries_marker("AUTHOR_SECRET", "SECRET"));
    }
}
