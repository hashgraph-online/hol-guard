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
    ["q8Zr4LmT", "2vXn9KpW"].concat()
}

#[test]
fn templates_in_string_literals_with_empty_credentials_are_clean() {
    for text in [
        "TEMPLATE = \"API_BASE_URL=http://127.0.0.1:3000\\nAPI_TOKEN=\\nNODE_ENV=development\\nSESSION_SECRET=\\nFEATURE_ROUTE_TIMEOUT_MS=2000\\n\"\n",
        "let template = \"API_TOKEN=\\nNODE_ENV=development\\n\";\n",
        "const env = 'SESSION_SECRET=\\r\\nPORT=3000';\n",
        "write(\"API_TOKEN=\\n\")\n",
        "let spaced = \"API_TOKEN=  \\nNODE_ENV=development\\n\";\n",
        "EMPTY_CREDENTIALS = \"API_BASE_URL=http://127.0.0.1:3000\\nAPI_TOKEN=\\nSESSION_SECRET=\\n\"\n",
        "SECRETS_TEMPLATE = 'API_TOKEN=\\nPORT=3000\\n'\n",
    ] {
        assert!(!flagged(text), "{text:?}");
    }
}

#[test]
fn escaped_breaks_before_a_credential_or_a_bare_word_stay_found() {
    let value = value();
    for text in [
        format!("TEMPLATE = \"API_TOKEN=\\nSESSION_SECRET={value}\\n\"\n"),
        format!("TEMPLATE = \"API_TOKEN=\\nNODE_ENV=dev\\nAPI_KEY={value}\"\n"),
        format!("TEMPLATE = \"API_TOKEN=\\n{value}\\n\"\n"),
        format!("TEMPLATE = \"API_TOKEN=\\n{value}\"\n"),
        format!("EMPTY_CREDENTIALS = \"API_TOKEN=\\nSESSION_SECRET={value}\\n\"\n"),
        format!("EMPTY_CREDENTIALS = \"API_TOKEN=\\n{value}\\n\"\n"),
        format!("API_SECRET = \"{value}\\n\"\n"),
        format!("API_SECRET = \"NAME={value}\"\n"),
        format!("MAIL_CREDENTIALS = \"user=mailer\\npass={value}\\n\"\n"),
        format!("TEMPLATE = \"API_TOKEN=\\nNODE_ENV=dev\\nclient_key={value}\\n\"\n"),
        "let template = \"API_TOKEN=\\nNODE_ENV=dev\n".to_string(),
    ] {
        assert!(flagged(&text), "{text:?}");
    }
}

#[test]
fn only_an_escaped_break_empties_the_value() {
    use super::is_settings_template;
    let never = |_: &str| false;
    let always = |_: &str| true;
    assert!(is_settings_template(
        "API_TOKEN=\\nNODE_ENV=dev",
        "\"",
        never
    ));
    assert!(!is_settings_template(
        "API_TOKEN=\\nNODE_ENV=dev",
        "\"",
        always
    ));
    assert!(!is_settings_template(
        "API_TOKEN=nNODE_ENV=dev",
        "\"",
        never
    ));
    assert!(!is_settings_template(
        "API_TOKEN=\\tNODE_ENV=dev",
        "\"",
        never
    ));
    assert!(!is_settings_template("API_TOKEN=\\nplainword", "\"", never));
    assert!(is_settings_template(
        "API_TOKEN=\\n",
        "NODE_ENV=dev\" more",
        never
    ));
    assert!(!is_settings_template(
        "API_TOKEN=\\n",
        "secretword\" more",
        never
    ));
    assert!(!is_settings_template(
        "API_TOKEN=\\nNODE_ENV=dev",
        "",
        never
    ));
    assert!(!is_settings_template(
        "API_TOKEN=\\n",
        "NODE_ENV=dev more",
        never
    ));
    assert!(!is_settings_template(
        "API_TOKEN=\\n",
        &format!("pass={}\"", value()),
        never
    ));
}
