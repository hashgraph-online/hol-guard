use crate::scan_text;
use guard_rules::MAX_SCAN_BYTES;

fn flagged(text: &str) -> bool {
    [false, true].into_iter().any(|local| {
        scan_text(text, local, true, MAX_SCAN_BYTES, None)
            .matches
            .iter()
            .any(|matched| matched.classifier == "credential-assignment")
    })
}

#[test]
fn a_parameter_or_field_typed_as_text_is_not_a_credential() {
    let mut held = Vec::new();
    for line in [
        "export function claimTokenHash(token: string): string {\n",
        "function hashToken(token: string) {\n",
        "const sign = (secret: string, body: string): string => {\n",
        "async function login(password: string, apiKey?: string): Promise<void> {\n",
        "  constructor(private readonly token: string) {}\n",
        "  token: string;\n",
        "  token?: string;\n",
        "  readonly apiKey: string;\n",
        "  password: string | undefined;\n",
        "  secret: string | null,\n",
        "  token: String,\n",
        "  token: Option<String>,\n",
        "  constructor(private token: string, private http: HttpClient) {}\n",
        "def connect(self, token: str, timeout: int = 30) -> None:\n",
        "fun verify(token: String): Boolean {\n",
        "fn sign(secret: &str) -> Result<Vec<u8>, Error> {\n",
        "  token: string; // bearer value for the API\n",
        "fn verify(token: &str) -> bool {\n",
        "pub fn sign(secret: &[u8], body: &str) -> String {\n",
        "def hash_token(token: str) -> str:\n",
        "def login(password: str, api_key: Optional[str] = None) -> None:\n",
        "    token: str\n",
        "    api_key: Optional[str] = None\n",
        "fun hashToken(token: String): String {\n",
        "func hashToken(token: String) -> String {\n",
        "func hashToken(token string) string {\n",
        "  token: z.string(),\n",
        "  token: z.string().min(1),\n",
    ] {
        if flagged(line) {
            held.push(line);
        }
    }
    assert!(held.is_empty(), "{held:#?}");
}

#[test]
fn a_typed_parameter_with_a_literal_default_or_an_unknown_type_keeps_the_finding() {
    let value = ["Kq7", "vX2m", "9LpR", "w4Tz", "Nb8e"].concat();
    for line in [
        format!("def login(password: str = \"{value}\") -> None:\n"),
        format!("function login(token: string = '{value}') {{\n"),
        format!("  api_key: Optional[str] = \"{value}\"\n"),
        format!("  token: {value},\n"),
        format!("  password: {value}\n"),
    ] {
        assert!(flagged(&line), "{line}");
    }
}

#[test]
fn a_field_closed_on_its_own_line_is_not_a_credential() {
    for line in [
        "class Session { token: string }\n",
        "class Config { password: string | null = null }\n",
        "protocol Signer { var apiKey: String { get } }\n",
    ] {
        assert!(!flagged(line), "{line}");
    }
}

#[test]
fn a_value_that_runs_on_past_its_type_keeps_the_finding() {
    let value = ["Kq7", "vX2m", "9LpR", "w4Tz", "Nb8e"].concat();
    for line in [
        format!("var apiKey: String {{ \"{value}\" }}\n"),
        format!("var apiKey: String {{ return \"{value}\" }}\n"),
        format!("password: string;{value}\n"),
        format!("password: string){value}\n"),
        format!("password: string{{{value}}}\n"),
    ] {
        assert!(flagged(&line), "{line}");
    }
}

/// The value pattern stops at a space, so `scan_text` never reaches these
/// lines through this check; the check itself still has to refuse them.
#[test]
fn a_word_after_a_closer_must_continue_the_declaration() {
    use crate::typed_parameter::is_typed_parameter;
    let value = ["Kq7", "vX2m", "9LpR", "w4Tz", "Nb8e"].concat();
    for rest in [
        format!(" string; {value}"),
        format!(" string, {value}"),
        format!(" string) {value}"),
        format!(" string | null = null; {value}"),
        " string; letmein".to_owned(),
        format!(" string; // {value}"),
        format!(" string, mode: {value})"),
        " string, label: \"x\")".to_owned(),
        " string, label: 'x')".to_owned(),
        format!(" string {{{value}}}"),
    ] {
        assert!(!is_typed_parameter("password:", &rest), "{rest}");
    }
    for rest in [
        " string, private http: HttpClient) {}",
        " str, timeout: int = 30) -> None:",
        " String): Boolean {",
        " &str) -> Result<Vec<u8>, Error> {",
        " string; // bearer value for the API",
        " string, apiKey?: string): Promise<void> {",
        " string }",
        " &'a str) -> &'a str {",
        " &'static str,",
        " String { get }",
    ] {
        assert!(is_typed_parameter("token:", rest), "{rest}");
    }
}
