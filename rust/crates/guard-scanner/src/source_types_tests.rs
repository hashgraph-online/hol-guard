use crate::scan_text;
use guard_rules::MAX_SCAN_BYTES;

fn flagged(text: &str) -> bool {
    scan_text(text, true, true, MAX_SCAN_BYTES, None)
        .matches
        .iter()
        .any(|matched| matched.classifier == "credential-assignment")
}

#[test]
fn a_type_is_not_a_credential() {
    for line in [
        "fn sign(secret: &[u8], body: &str) -> String {",
        "def call(token: Token) -> None:",
        "function read(token: string): string {",
        "    api_key: Optional[str] = None,",
        "def open(api_key: Optional[str] = None) -> None:",
        "    auth_token: impl Fn() -> Option<String>,",
        "fn check(password: String) -> bool {",
    ] {
        assert!(!flagged(line), "{line}");
    }
}

#[test]
fn a_comparison_with_a_flag_or_a_kind_is_not_a_credential() {
    for line in [
        "if token == \"--quiet\" || token.starts_with(\"--mode=\") {",
        "if token == '*' || token == '?' {",
        "if (typeof settings.API_TOKEN === \"string\" && ready) {",
    ] {
        assert!(!flagged(line), "{line}");
    }
}

#[test]
fn a_pattern_that_finds_credentials_is_not_one() {
    for line in [
        "SERVICE_TOKEN = re.compile(r\"[A-Za-z0-9_-]{20,}\")",
        "CLIENT_SECRET = re.compile(r\"(?i)bearer\\s+\\S+\")",
        "TOKEN = re.compile(r\"token\\s*=\\s*(.+)\")",
        "URL_PASSWORD = r\"(?i)[a-z][a-z0-9+.-]*://[^/]+\"",
        "    r\"invite-token=(?P<token>[A-Za-z0-9_-]+)\",",
        "grep -E 'access-token=[A-Za-z0-9_~%+-]+' notes.txt",
    ] {
        assert!(!flagged(line), "{line}");
    }
}

#[test]
fn values_beside_types_and_patterns_are_still_credentials() {
    let live = concat!("Kq7xY2mN", "9pL4vR8tW3sZ");
    for line in [
        format!("def call(token: str = \"{live}\") -> None:"),
        "def call(token: str = \"winterharbour\") -> None:".to_owned(),
        "password: Winterharbour".to_owned(),
        "password: Winterharbour, user: sam".to_owned(),
        "(password: Winterharbour)".to_owned(),
        "'password': 'string)'".to_owned(),
        format!("if token == \"{live}\" {{"),
        "if password == \"winter-harbour-29\" {".to_owned(),
        format!("TOKEN = re.compile(r\"{live}\")"),
        format!("TOKEN = re.compile(r\"(?i){live}\")"),
        "PASSWORD = re.compile(r\"(?i)winter harbour lantern field\")".to_owned(),
        "PASSWORD = re.compile(r\"(?i)harbour77lantern\")".to_owned(),
        format!("TOKEN = r\"{live}\""),
        format!("token=[a-z{live}"),
        "token=[a-z]winterharbour".to_owned(),
        format!("TOKEN = r\"[a-z]+\" + \"{live}\""),
        "PASSWORD = r\"winterharbour\"; note(r\"[a-z]+\")".to_owned(),
        format!("if token == \"--\" + \"{live}\" {{"),
        format!("if token == \"--\" || \"{live}\" {{"),
        "if token == \"--\" or 'winterharbour':".to_owned(),
        "if token == \"--\" or name or 'winterharbour':".to_owned(),
        "token == \"--\" ? name : 'winterharbour'".to_owned(),
        "TOKEN = re.compile(r\"(?i)winterharbour\")".to_owned(),
        "TOKEN = re.compile(r\"winterharbour\\s\")".to_owned(),
        "PASSWORD = r\"winterharbour(.*)\"".to_owned(),
        "PASSWORD = r\"winterharbour(.+)\"".to_owned(),
        "TOKEN = re.compile(r\"winterharbour\\s*\")".to_owned(),
        "TOKEN = re.compile(r\"\\bwinterharbour\\b\")".to_owned(),
        "PASSWORD = r\"winterharbour\"".to_owned(),
    ] {
        assert!(flagged(&line), "{line}");
    }
}
