use super::unwrapped;
use crate::line_view::OwnedLine;
use crate::scan_text;
use guard_rules::MAX_SCAN_BYTES;

fn flagged(text: &str) -> bool {
    scan_text(text, true, true, MAX_SCAN_BYTES, None)
        .matches
        .iter()
        .any(|matched| matched.classifier == "credential-assignment")
}

// Built from parts so this file carries no credential-shaped line.
fn value() -> String {
    ["Qm7vK2pX", "9tLwR4nZ8sYdEe"].concat()
}

#[test]
fn code_lines_kept_as_strings_read_like_the_bare_lines() {
    for text in [
        r#"    "        'X-Guard-Token': connection.authToken,","#,
        r#"    "        'X-Guard-Token': connection.authToken""#,
        r#"    "        authToken: connection.authToken,","#,
        r#"    "    'Authorization': config.token,\n","#,
        r#"    "  token = config.token\n","#,
        r#"    "  token = os.environ[\"API_TOKEN\"]\n","#,
        r#"    "    const token = await signToken(user.id);\n","#,
        r#"    "api_key = settings.api_key\n","#,
        r#"    "headers = {\"Authorization\": config.token}\n","#,
        r#"    '        \'X-Api-Key\': settings.apiKey,',"#,
        r#"    `        'X-Api-Key': settings.apiKey,`,"#,
        r#"["  'X-Guard-Token': connection.authToken,"]"#,
        r#"      "code": "        'X-Guard-Token': connection.authToken,","#,
        r#"    "      headers: { 'X-Guard-Token': connection.authToken, 'Accept': 'application/json' },","#,
    ] {
        assert!(!flagged(text), "{text}");
    }
}

#[test]
fn a_rendered_template_listing_reads_clean() {
    let listing = [
        "[",
        r#"  ["#,
        r#"    "    const response = await fetch(url, {","#,
        r#"      "headers": {"#,
        r#"    "        'X-Guard-Token': connection.authToken,","#,
        r#"    "        'Content-Type': 'application/json',","#,
        r#"    "      },","#,
        r#"    "    });","#,
        r#"  ]"#,
        "]",
    ]
    .join("\n");
    assert!(!flagged(&listing), "{listing}");
}

#[test]
fn a_literal_credential_inside_a_string_line_is_still_found() {
    let value = value();
    assert!(flagged(&format!("token = \"{value}\"")));
    for text in [
        format!(r#"    "  token = \"{value}\"\n","#),
        format!(r#"    "        'X-Guard-Token': '{value}',","#),
        format!(r#"    "  api_key = {value}\n","#),
        format!(r#"    "token": "{value}","#),
        format!(r#"    "  token = connection.authToken + '{value}'","#),
        format!(r#"    "  token = \x41{value}","#),
        format!(r#"    "  token = config.token\n  secret = '{value}'\n","#),
        format!(r#"    '  password = "{value}"\n',"#),
    ] {
        assert!(flagged(&text), "{text}");
    }
}

#[test]
fn only_a_whole_line_string_is_decoded() {
    assert_eq!(
        unwrapped(r#"  "  a = b.c,\n","#, 4).as_deref(),
        Some("  a = b.c,\n")
    );
    assert_eq!(unwrapped(r#"  "a = b" + c"#, 4), None);
    assert_eq!(unwrapped(r#"  "a = b"#, 4), None);
    assert_eq!(unwrapped(&format!("  \"a = {}u0062\",", '\\'), 4), None);
    assert_eq!(unwrapped(r#"  "a": "b","#, 2), None);
    assert_eq!(unwrapped(r#"  "a = b","#, 2).as_deref(), Some("a = b"));
    assert_eq!(unwrapped(r#"  "a": "b = c","#, 8).as_deref(), Some("b = c"));
    assert_eq!(unwrapped("  a = b", 2), None);
}

fn is_clean(matched: &str, preceding: &str, rest: &str, flagged: impl Fn(&str) -> bool) -> bool {
    super::is_clean(
        matched,
        &OwnedLine::new(preceding, matched, rest).view(),
        flagged,
    )
}

#[test]
fn the_line_cap_is_checked_before_the_line_is_copied() {
    let never = |_: &str| false;
    // A short string line after a long earlier line is still read.
    let earlier = format!("{}\n    \"", "y".repeat(10_000));
    assert!(is_clean("abc", &earlier, "\",", never));
    // A line over the cap is not decoded, whatever precedes the match.
    let long = format!("    \"{}", "x".repeat(5_000));
    assert!(!is_clean("abc", &long, "\",", never));
    assert!(!is_clean(
        "abc",
        "    \"",
        &format!("{}\",", "z".repeat(5_000)),
        never
    ));
    // The look-back window starts on a character boundary.
    let wide = format!("    \"{}", "é".repeat(3_000));
    assert!(!is_clean("abc", &wide, "\",", never));
}
