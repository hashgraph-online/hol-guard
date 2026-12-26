use crate::scan_text;
use guard_rules::MAX_SCAN_BYTES;

fn flagged(text: &str) -> bool {
    scan_text(text, true, true, MAX_SCAN_BYTES, None)
        .matches
        .iter()
        .any(|matched| matched.classifier == "credential-assignment")
}

#[test]
fn a_name_a_declaration_reads_from_is_not_a_credential() {
    for line in [
        "let credential = value;",
        "let credential = &request.auth.header;",
        "let token = &words[index];",
        "let mut secret = words;",
        "    let client_secret = value",
        "let auth_token = match kind {",
        "let password = if ready {",
        "const secret = settings.signing;",
        "var password = request.form",
        "val apiToken = session.current",
        "if let Some(x) = y { let token = x; }",
        "token: self.base,",
        "password = self.stored",
        "    secret: &entry.value,",
        "let secret = [7u8; 32];",
        "let is_secret = |name: &str| names.contains(name);",
        "let has_token = kind == other::kind;",
        "return ready ? { api_token: row.token } : {};",
    ] {
        assert!(!flagged(line), "{line}");
    }
}

#[test]
fn a_path_or_a_match_arm_is_not_a_credential() {
    for line in [
        "use crate::credential::{Store, Reader};",
        "use crate::secret::Store;",
        "    let found = secret::read(&path)?;",
        "        Kind::Token => \"client_secret_basic\",",
        "        Kind::Password => \"password label\",",
        "        Kind::Secret => value.len(),",
    ] {
        assert!(!flagged(line), "{line}");
    }
}

#[test]
fn a_path_joined_from_a_member_is_not_a_credential() {
    assert!(!flagged(
        "    \"api_token\": self.base / \"tools\" / \"issue-key\","
    ));
    for line in [
        "This is a secret: winterharbour-lantern-meadow",
        "This is a secret: the user's word is Kq7xY2mN9pL4vR8t for everyone",
        "This is a password: the user's own note says so, and it stays out.",
        "secret: the user's own note says so, and it stays out.",
        "    \"api_token\": self.base / \"Kq7xY2mN9pL4vR8t\",",
    ] {
        assert!(flagged(line), "{line}");
    }
}

#[test]
fn a_typed_constant_is_judged_by_its_literal() {
    assert!(!flagged("const TOKEN: &str = \"token\";"));
    assert!(!flagged("const TOKEN: &str = \"<your-token>\";"));
    for literal in ["Kq7xY2mN9pL4vR8t", "winter-harbour-29"] {
        assert!(flagged(&format!("const SECRET: &str = \"{literal}\";")));
        assert!(flagged(&format!(
            "static PASSWORD: &'static str = \"{literal}\";"
        )));
    }
}

#[test]
fn a_mask_printed_by_a_build_log_is_not_a_credential() {
    assert!(!flagged("  SERVICE_API_TOKEN: ***"));
    assert!(flagged("  SERVICE_API_TOKEN: ***winterharbour29"));
}

#[test]
fn literal_values_beside_source_syntax_are_still_credentials() {
    let live = "Kq7xY2mN9pL4vR8t";
    for line in [
        format!("let token = \"{live}\";"),
        format!("let token = {live};"),
        "let password = hunter2".to_owned(),
        "let password = correcthorsebatterystaple;".to_owned(),
        format!("let token = prefix + \"{live}\";"),
        "let token = prefix + \"prod-live-value\";".to_owned(),
        "let token = stored || \"prod-live-value\";".to_owned(),
        format!("let token = pick(\"{live}\");"),
        "let secret = [\"winterharbour\", \"29\"].concat();".to_owned(),
        "password = correct.horse".to_owned(),
        "{ password: correct.horse }".to_owned(),
        format!("{{ api_token: row.token + \"{live}\" }}"),
        "password: value".to_owned(),
        "let token = value\n    + \"winterharbour29\";".to_owned(),
        "let token = value\n+ \"winterharbour29\";".to_owned(),
        "const token=$app_password\n    + \"winterharbour29\";".to_owned(),
        "let token = value\n    .expect(\"message\") + \"winterharbour29\";".to_owned(),
        "let password = if ready {\n    \"winterharbour29\"\n} else {\n    other\n};".to_owned(),
        "token: self.base / \"correct-horse-battery-staple\"".to_owned(),
        "const token = value\n    ?? 'winterharbour29';".to_owned(),
        format!("secret::{live}"),
        format!("Kind::Secret => \"{live}\","),
        "'password' => 'winterharbour'".to_owned(),
        "Kind::Secret => \"correct horse battery staple\",".to_owned(),
        "Kind::Secret => \"correct horse battery\",".to_owned(),
        "Kind::Secret => \"correct_horse_battery\",".to_owned(),
        "Kind::Secret => \"correct-horse\",".to_owned(),
        "password = {user.password}".to_owned(),
        "outlet password = harbour".to_owned(),
        format!("token: self.base + \"{live}\","),
        format!("let token = value; let password = \"{live}\";"),
    ] {
        assert!(flagged(&line), "{line}");
    }
}

#[test]
fn a_literal_behind_a_name_or_an_empty_string_keeps_the_finding() {
    for line in [
        "const TOKEN: &str = \"\" + \"Kq7xY2mN9pL4vR8t\";",
        "const TOKEN: string = '' + 'Kq7xY2mN9pL4vR8t';",
        "return { apiToken: row.token?.id ?? \"Kq7xY2mN9pL4vR8t\" };",
        "return { apiToken: row.token?.concat(\"Kq7xY2mN9pL4vR8t\") };",
    ] {
        assert!(flagged(line), "{line}");
    }
    assert!(!flagged("return { apiToken: row.token?.id };"));
}
