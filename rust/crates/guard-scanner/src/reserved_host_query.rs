//! A credential-named query parameter in a link to a reserved example host.
//!
//! Tests and docs write `https://app.example.test/review?token=abc123` to check
//! that a link's parameters are redacted, or to show where a parameter goes.
//! `example.com`, `example.net`, `example.org` and every name under `.test`,
//! `.example` and `.invalid` are reserved (RFC 2606, RFC 6761) and never reach
//! a real service, so the value has nowhere to be used. A value with the shape
//! of a generated key keeps its finding, since that may be a real one pasted
//! into a sample link, and so does a link that carries an account (`user@`)
//! or names `localhost`, which can be a real local service, and so does a
//! parameter behind a second link nested in the first one.

/// Whether `matched` is a parameter of a URL to a reserved example host that
/// ends `preceding`, where neither its value nor any later parameter looks
/// generated.
pub(crate) fn is_reserved_host_query(matched: &str, preceding: &str) -> bool {
    if !preceding.ends_with(['?', '&'])
        || !matched.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
    {
        return false;
    }
    let url_start = preceding
        .char_indices()
        .rev()
        .find(|&(_, c)| {
            c.is_whitespace()
                || matches!(
                    c,
                    '"' | '\'' | '`' | '<' | '>' | '(' | ')' | '[' | ']' | '{' | '}'
                )
        })
        .map_or(0, |(index, c)| index + c.len_utf8());
    let url = &preceding[url_start..];
    let Some(scheme_end) = url.find("://") else {
        return false;
    };
    let scheme = &url[..scheme_end];
    if scheme.is_empty()
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-'))
    {
        return false;
    }
    let after_scheme = &url[scheme_end + 3..];
    // A second link nested in this one (`?next=https://real.host/cb?token=`)
    // carries the parameter to its own host, not the reserved one, however
    // its separator is spelled.
    if carries_second_link(after_scheme) {
        return false;
    }
    let authority = &after_scheme[..after_scheme
        .find(['/', '\\', '?', '#'])
        .unwrap_or(after_scheme.len())];
    if authority.contains('@') {
        return false;
    }
    let host = authority
        .split(':')
        .next()
        .unwrap_or_default()
        .trim_end_matches('.');
    // A hostname has only letters, digits, `-` and `.`; anything else (a
    // backslash a browser reads as a path separator, a percent escape) means
    // the reserved name is not the host the link reaches.
    if !host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.'))
        || !is_reserved_example_host(host)
    {
        return false;
    }
    // The match runs on past `&` and `#` to the end of the link, so every
    // later parameter and the fragment are judged too.
    let value = super::assignment_value(matched).unwrap_or_default();
    // A percent escape splits the runs the generated-value checks look for,
    // so an encoded key would read as a short sample. The checks therefore
    // run on the decoded text as well as the raw text.
    let Some(decoded) = percent_decoded(value) else {
        return false;
    };
    !value.is_empty()
        && !value.starts_with(['&', '#'])
        && !carries_second_link(value)
        && !carries_second_link(&decoded)
        && ![value, decoded.as_str()].iter().any(|text| {
            super::has_long_alphanumeric_run(text) || super::has_mixed_case_key_run(text)
        })
}

/// Decodes `%XX` escapes. A value that still holds an escape after one pass
/// was encoded more than once, which no sample link needs, so it gets no
/// decoded form and keeps its finding.
fn percent_decoded(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if let Some(byte) = bytes
                .get(index + 1..index + 3)
                .and_then(|pair| std::str::from_utf8(pair).ok())
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
            {
                out.push(byte);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    let decoded = String::from_utf8_lossy(&out).into_owned();
    percent_decoded_once_is_plain(&decoded).then_some(decoded)
}

fn percent_decoded_once_is_plain(decoded: &str) -> bool {
    !decoded.as_bytes().windows(3).any(|window| {
        window[0] == b'%' && window[1].is_ascii_hexdigit() && window[2].is_ascii_hexdigit()
    })
}

/// A later parameter can name another link. Browsers read `\` as `/` in
/// http(s) links and accept `https:/host`, and redirect parameters are
/// usually percent-encoded, so any slash-like separator counts.
fn carries_second_link(value: &str) -> bool {
    let lowered = value.to_ascii_lowercase();
    ["//", ":/", "\\", "%2f", "%5c"]
        .iter()
        .any(|separator| lowered.contains(separator))
}

fn is_reserved_example_host(host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    let Some((rest, tld)) = host.rsplit_once('.') else {
        return false;
    };
    if rest.is_empty() || rest.split('.').any(str::is_empty) {
        return false;
    }
    match tld {
        "test" | "example" | "invalid" => true,
        "com" | "net" | "org" => rest == "example" || rest.ends_with(".example"),
        _ => false,
    }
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
    fn a_sample_link_to_a_reserved_host_is_not_a_credential() {
        for text in [
            "const draft = 'Draft notes https://dashboard.example.test/review?token=abc123 for the board';\n",
            "    const draft = 'see https://app.example.test/cb?access_token=not-a-real-one&state=x';\n",
            "    const draft = 'see https://example.test/hook?secret=placeholder';\n",
            "fetch(`https://api.example.com/v1/items?page=2&api_key=demo-key`)\n",
            "Open https://portal.example.org:8443/share?password=hunter2 to see the form.\n",
            "<a href=\"https://docs.example/login?auth_token=sample\">sign in</a>\n",
            "redirect: https://sso.example.invalid/callback?state=1&token=abc\n",
            "- [link](https://example.net/reset?token=reset-1)\n",
            "x\u{a0}https://app.example.test/r?token=abc123 now\n",
            "x\u{2003}https://app.example.test/r?token=abc123 now\n",
            "x\u{3000}https://app.example.test/r?token=abc123 now\n",
        ] {
            assert!(!flagged(text), "{text}");
        }
    }

    #[test]
    fn a_percent_encoded_generated_value_keeps_the_finding() {
        // Built from pieces so the file holds no key-shaped literal.
        let key: String = ["Qw8", "Zt4", "Lm2", "Rx6", "Vb9", "Hn3", "Jk7", "Pd5"].concat();
        let encoded: String = key.bytes().map(|byte| format!("%{byte:02X}")).collect();
        for parameter in ["token", "api_key", "access_token"] {
            let plain = format!("see https://app.example.test/?{parameter}={key}\n");
            let escaped = format!("see https://app.example.test/?{parameter}={encoded}\n");
            let partly = format!("see https://app.example.test/?{parameter}=ab%2D{key}\n");
            assert!(flagged(&plain), "plain {parameter}");
            assert!(flagged(&escaped), "escaped {parameter}");
            assert!(flagged(&partly), "partly escaped {parameter}");
        }
        assert!(!flagged("see https://app.example.test/?token=abc123\n"));
    }

    #[test]
    fn a_real_host_an_account_or_a_generated_value_keeps_the_finding() {
        let generated = ["Kq7", "vX2m", "9LpR", "w4Tz", "Nb8e"].concat();
        let long_run = "a1".repeat(12);
        let hex = ["9f3c", "0a7e", "41b2", "d86c"].concat();
        for text in [
            "see https://dashboard.example-corp.com/review?token=abc123 now\n".to_string(),
            "see https://example.com.evil.io/review?token=abc123 now\n".to_string(),
            "see https://localhost:3000/review?token=abc123 now\n".to_string(),
            "see https://ci.test.io/review?token=abc123 now\n".to_string(),
            "see https://alice@app.example.test/review?token=abc123 now\n".to_string(),
            format!("see https://app.example.test/review?token={generated} now\n"),
            format!("see https://app.example.test/review?token={long_run} now\n"),
            "token=abc123 https://app.example.test/review?\n".to_string(),
            format!("see https://app.example.test/?token=abc123&api_key={generated} now\n"),
            format!("see https://app.example.test/?token=abc123#{generated} now\n"),
            format!("see https://app.example.test/go?u=https://api.example-corp.com/cb?token={hex} now\n"),
            format!("see https://app.example.test/?token=abc&next=https://api.example-corp.com/cb?token={hex} now\n"),
            format!("see https://app.example.test/go?u=//api.example-corp.com/cb?token={hex} now\n"),
            format!("see\u{a0}https://app.example.test/go?u=https://api.example-corp.com/cb?token={hex}\n"),
            format!("see https://app.example.test/?token=abc&next=https%3A%2F%2Fapi.example-corp.com%2Fcb%3Ftoken%3D{hex} now\n"),
            format!("see https://app.example.test/?token=abc&next=https:\\api.example-corp.com/cb?token={hex} now\n"),
            format!("see https://app.example.test/?token=abc&next=https:/api.example-corp.com/cb?token={hex} now\n"),
            format!("see https://app.example.test/?token=abc&next=https%3A%5C%5Capi.example-corp.com%5Ccb?token={hex} now\n"),
            format!("see https://api.example-corp.com\\.example.test/cb?token={hex} now\n"),
            format!("see https://api.example-corp.com%2F.example.test/cb?token={hex} now\n"),
            format!("see https://app.example.test/go?u=https:/api.example-corp.com/cb?token={hex}"),
            format!("see https://app.example.test/go?u=https:\\api.example-corp.com/cb?token={hex}"),
            format!("see https://app.example.test/go?u=https:%2F%2Fapi.example-corp.com/cb?token={hex}"),
        ] {
            assert!(flagged(&text), "{text}");
        }
    }

    #[test]
    fn an_escaped_later_parameter_leaves_a_sample_link_alone() {
        for text in [
            "curl 'https://example.test/items?api_key=sample-key&tags%5B%5D=one'",
            "see https://docs.example.com/list?token=demo&filter%3Dname=a%20b",
        ] {
            assert!(!flagged(text), "{text}");
        }
    }

    #[test]
    fn an_escape_that_joins_a_raw_key_run_keeps_the_finding() {
        let value = ["aB3d", "%2B", "xY7z", "Q9wK", "2m"].concat();
        let text = format!("https://example.test/?token={value}");
        assert!(flagged(&text), "{text}");
    }

    #[test]
    fn a_doubly_escaped_value_keeps_the_finding() {
        let text = "https://example.test/?token=%2541%2542%2543";
        assert!(flagged(text), "{text}");
    }
}
