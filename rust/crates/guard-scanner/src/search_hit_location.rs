//! A search hit's file and line prefix, not a credential.
//!
//! `grep -n` and `rg -n` print each hit as `<path>:<line>:<text>`, and
//! `rg --column` adds `<column>:`. A file whose name ends in a credential
//! word, such as a C++ standard header called `stop_token`, makes the credential
//! assignment rule read the last path component as a setting name and the line
//! number as its value, so looking up an ordinary declaration there was
//! flagged as a leaked key.
//!
//! A match is a hit prefix when all of these hold:
//!
//! - the name starts right after a `/` inside one whitespace-bounded word, so
//!   it is the last component of a path (a bare `token:12:` is not);
//! - nothing in that path word is an assignment mark (`=`, `:` or a quote),
//!   so `password=/x/token:12:` and `token:value/x/token:12:` stay flagged;
//! - the value is only a line number of at most seven digits and a `:`,
//!   optionally followed by a column in the same form, and the match ends
//!   there. Text written straight after the last `:` is part of the value, so
//!   a credential beside the prefix (`/x/token:12:value`) stays flagged, and
//!   so does a value with no closing `:` (`/api/token:12345`).
//!
//! The hit's text is its own match, so a credential assignment inside it is
//! still found there.

/// The longest line or column number read.
const MAX_DIGITS: usize = 7;

/// Whether `matched`, the start of which follows `preceding` on its line, is
/// a search hit's `<path>:<line>:` prefix with the file's last component read
/// as the key.
pub(crate) fn is_search_hit_prefix(matched: &str, preceding: &str, rest_of_line: &str) -> bool {
    let Some(separator) = matched.find([':', '=']) else {
        return false;
    };
    let (name, value) = (&matched[..separator], &matched[separator..]);
    // The rule's key is a bare word; a space before the separator
    // (`token :12:`) is an assignment, not a file name.
    if name.is_empty()
        || !name
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '_' | '-'))
        || !numbers(value)
    {
        return false;
    }
    // The match ends at a quote, so text glued on after it
    // (`token:12:'value'`) is read here, not by the rule.
    if !rest_of_line.is_empty() && !rest_of_line.starts_with(char::is_whitespace) {
        return false;
    }
    // The nearest mark behind the name must be a blank or nothing at all,
    // so the read stops at that mark instead of walking the whole word.
    let mark = preceding.rfind(|character: char| {
        character.is_whitespace() || matches!(character, '=' | ':' | '"' | '\'' | '`')
    });
    preceding.ends_with('/')
        && mark.is_none_or(|at| preceding[at..].starts_with(char::is_whitespace))
}

/// Whether `value` is `:<line>:` or `:<line>:<column>:`.
fn numbers(value: &str) -> bool {
    let Some(rest) = value.strip_prefix(':') else {
        return false;
    };
    let Some(body) = rest.strip_suffix(':') else {
        return false;
    };
    let mut parts = body.split(':');
    let line = parts.next();
    let column = parts.next();
    parts.next().is_none() && line.is_some_and(number) && column.is_none_or(number)
}

fn number(text: &str) -> bool {
    (1..=MAX_DIGITS).contains(&text.len()) && text.bytes().all(|byte| byte.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use crate::scan_text;
    use guard_rules::MAX_SCAN_BYTES;

    fn credential_assignment(text: &str) -> bool {
        scan_text(text, true, true, MAX_SCAN_BYTES, None)
            .matches
            .iter()
            .any(|matched| matched.classifier == "credential-assignment")
    }

    #[test]
    fn search_hits_in_credential_named_files_are_not_credentials() {
        for text in [
            "/usr/include/c++/13/stop_token:244:  class stop_source\n",
            "/usr/include/c++/13/stop_token:244:  class stop_source;\n",
            "src/auth/token:12:  fn issue() {\n",
            "src/auth/token:12:30:  fn issue() {\n",
            "docs/secret:3:  see the guide\n",
            "app/lib/password:7:  class Form\n",
        ] {
            assert!(!credential_assignment(text), "{text}");
        }
    }

    #[test]
    fn values_and_paths_that_are_not_hit_prefixes_stay_credentials() {
        // Built at runtime so secret scanners do not read the test source as a leak.
        let word = ["to", "ken"].concat();
        for text in [
            format!("{word}:12:  class stop_source\n"),
            format!("/api/{word}:12345\n"),
            format!("/x/{word}:12:Kq7xY2mN9pL4vR8\n"),
            format!("/x/{word}:12:'Kq7xY2mN9pL4vR8'\n"),
            format!("/x/{word} :12:\n"),
            format!("/x/{word}:123456789:  class stop_source\n"),
            format!("/x/{word}: 12:  class stop_source\n"),
            format!("/x/{word}=12:  class stop_source\n"),
            format!("{word}=/x/{word}:12:  class stop_source\n"),
            format!("{word}:Kq7xY2mN9pL4/x/{word}:12:  class stop_source\n"),
            format!("\"/x/{word}:12:  class stop_source\n"),
        ] {
            assert!(credential_assignment(&text), "{text}");
        }
    }
}
