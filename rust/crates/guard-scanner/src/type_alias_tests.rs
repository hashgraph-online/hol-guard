use crate::scan_text;
use guard_rules::MAX_SCAN_BYTES;

fn flagged(text: &str) -> bool {
    scan_text(text, false, true, MAX_SCAN_BYTES, None)
        .matches
        .iter()
        .any(|matched| matched.classifier == "credential-assignment")
}

#[test]
fn a_type_alias_named_for_what_it_carries_is_not_a_credential() {
    for line in [
        "pub(in crate::pretool) type Token = (String, bool);\n",
        "pub(crate) type Token = (String, bool);\n",
        "type Token = String;\n",
        "pub type AuthToken<'a> = &'a str;\n",
        "type ApiKey = Vec<u8>;\n",
        "type SecretMap = HashMap<String, Arc<dyn Fn() -> Result<String>>>;\n",
        "export type ApiKey = string;\n",
        "export type Token = { value: string; expiresAt: number };\n",
        "type Password = string | null;\n",
        "type TokenKind = \"access\" | \"refresh\";\n",
        "export type TokenKind = 'access' | 'refresh';\n",
        "type Width = u8 | i128 | Int32 | float64;\n",
        "type Token = Box<dyn Fn() -> String>;\n",
        "typealias Token = () -> String\n",
        "export type TokenKind = 'access-token' | 'refresh-token';\n",
        "type TokenKind = \"access-token\" | \"refresh-token\";\n",
        "pub type Token<'a> = HashMap<&'a str, &'a str>;\n",
        "pub type Hashes<'a> = HashMap<&'a str, &'static [u8]>;\n",
        "declare type Credential = Record<string, unknown>;\n",
        "typealias Token = String\n",
        "public typealias AuthToken = [UInt8]\n",
        "using Token = std::string;\n",
        "type Token = tuple[str, bool]\n",
        "type Token = string\n",
        "   20:pub(crate) type Token = (String, bool);\n",
        "20\ttype Token = (String, bool);\n",
    ] {
        assert!(!flagged(line), "{line:?}");
    }
}

#[test]
fn a_value_after_a_type_keyword_that_reads_as_a_token_stays_flagged() {
    let token = format!("ghp_{}", "a1B2c3D4e5".repeat(4));
    let lower = format!("sk-{}", "4f9a2c7e1b".repeat(3));
    for line in [
        // A quoted literal that is no short lowercase word.
        format!("type Token = \"{token}\";\n"),
        format!("type Token = '{lower}';\n"),
        // A long identifier holding digits.
        format!("type Token = {token};\n"),
        // No declaring keyword, or one that is not at the start of the line.
        format!("Token = \"{token}\"\n"),
        format!("let type_token = \"{token}\";\n"),
        format!("my type Token = \"{token}\"\n"),
        // A lifetime-shaped piece inside a quoted literal stays in the literal.
        format!("type Token = \"access'{lower}\";\n"),
        // A short or punctuation-split value holding digits.
        "type Token = a9f3k2;\n".to_owned(),
        // Split so the repository secret scan does not read the fixture.
        format!("type Token = q8Wm{};\n", "3Kx7Pz2R"),
        "type Token = 4f9a2c7e;\n".to_owned(),
        // A bare minus, plus or slash is no type syntax.
        format!("type Token = a-{lower};\n"),
        format!("type Token = {lower}+x;\n"),
        // An expansion is not a type.
        format!("type Token = $({token})\n"),
    ] {
        assert!(flagged(&line), "{line:?}");
    }
}
