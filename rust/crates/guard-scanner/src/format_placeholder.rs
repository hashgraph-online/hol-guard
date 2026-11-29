//! Format strings that fill a credential in later.
//!
//! Source and tests build credential-shaped text with a format string, such
//! as Rust's `format!("Token: gho_{}", mask)` or Python's
//! `f"token={value}"`. The text holds only a short prefix and a placeholder;
//! the value comes from elsewhere when the string is built, so reading the
//! source shows no secret.

/// The longest visible prefix before the placeholder.
const MAX_PREFIX: usize = 12;

/// The longest placeholder body, such as `0`, `token` or `:?`.
const MAX_SPEC: usize = 32;

/// Whether a credential assignment's value is a short prefix followed by a
/// format placeholder inside a string literal, with no literal text joined
/// after it. The rule stops the value at a brace, so the placeholder's body
/// may sit in the match, in `rest_of_line`, or across both. An unquoted
/// `{user.password}` is an object or JSX expression, not a format string,
/// and a `+` after the placeholder may join a literal to it.
pub(crate) fn is_format_placeholder(matched: &str, preceding: &str, rest_of_line: &str) -> bool {
    let Some(index) = matched.find([':', '=']) else {
        return false;
    };
    let value = matched[index + 1..].trim_start();
    let quoted = value.starts_with(['"', '\''])
        || inside_string(&format!(
            "{}{}",
            &preceding[preceding.rfind(['\n', '\r']).map_or(0, |at| at + 1)..],
            &matched[..index]
        ));
    let value = value.strip_prefix(['"', '\'']).unwrap_or(value);
    let Some((prefix, opened)) = value.split_once('{') else {
        return false;
    };
    let Some(close) = rest_of_line.find('}') else {
        return false;
    };
    let spec = format!("{opened}{}", &rest_of_line[..close]);
    let after = &rest_of_line[close + 1..];
    quoted
        && prefix.len() <= MAX_PREFIX
        && prefix
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        && spec.len() <= MAX_SPEC
        && spec.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b':' | b'?' | b'#')
        })
        && !after.starts_with(|next: char| {
            next.is_ascii_alphanumeric() || matches!(next, '_' | '-' | '{' | '}')
        })
        && !after.contains('+')
}

/// Whether a double-quoted string is open at the end of `text`.
fn inside_string(text: &str) -> bool {
    let mut open = false;
    let mut escaped = false;
    for character in text.chars() {
        match character {
            _ if std::mem::take(&mut escaped) => {}
            '\\' => escaped = true,
            '"' => open = !open,
            _ => {}
        }
    }
    open
}

#[cfg(test)]
mod tests {
    use crate::scan_text;
    use guard_rules::MAX_SCAN_BYTES;

    fn flagged(text: &str, local_content: bool) -> bool {
        scan_text(text, local_content, true, MAX_SCAN_BYTES, None)
            .matches
            .iter()
            .any(|matched| matched.classifier == "credential-assignment")
    }

    #[test]
    fn a_format_string_that_fills_the_value_in_later_holds_no_secret() {
        for line in [
            "        let report = format!(\"  - Token: gho_{}\\n  - Scopes: repo\\n\", mask);\n",
            "    line = f\"token={value}\"\n",
            "    line = \"password: {0}\".format(secret)\n",
            "    println!(\"api_key = {:?}\", key);\n",
            "    let header = format!(\"token: ghp_{token}\");\n",
        ] {
            assert!(!flagged(line, true), "{line}");
            assert!(!flagged(line, false), "{line}");
        }
    }

    #[test]
    fn a_placeholder_joined_to_literal_text_stays_flagged() {
        let tail = "Kq7vR2xT9m".repeat(2);
        for line in [
            format!("    line = f\"token={{value}}{tail}\"\n"),
            format!("    line = f\"token={tail}{{value}}\"\n"),
            format!("    line = \"token: gho_{{}}-{tail}\"\n"),
            format!("    line = \"token: gho_{{{{}}{tail}\"\n"),
            format!("    line = \"token: gho_{{\\\"x\\\"}}{tail}\"\n"),
        ] {
            assert!(flagged(&line, true), "{line}");
        }
    }

    #[test]
    fn a_placeholder_outside_a_string_or_before_a_join_stays_flagged() {
        for line in [
            "    password = {secret}\n",
            "    line = f\"token={value}\" + \"live-suffix\"\n",
        ] {
            assert!(flagged(line, true), "{line}");
        }
    }
}
