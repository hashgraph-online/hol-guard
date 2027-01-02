//! Static credential-shaped identifier classifier, with no value lookup.
// Python re.I matches ASCII letters against these four extra scalars.
pub(super) fn regex_ascii_fold(ch: char) -> char {
    match ch {
        '\u{0130}' | '\u{0131}' => 'i',
        '\u{017f}' => 's',
        '\u{212a}' => 'k',
        _ => ch.to_ascii_lowercase(),
    }
}
pub fn credential_name(name: &str, indirect: bool) -> bool {
    if !indirect {
        let upper = name.to_uppercase();
        if ["_NAME", "_VAR", "_ENV", "_FILE", "_PATH"]
            .iter()
            .any(|suffix| upper.ends_with(suffix))
        {
            return false;
        }
    }
    let folded: String = name.chars().map(regex_ascii_fold).collect();
    let parts = folded.split('_').collect::<Vec<_>>();
    for (i, part) in parts.iter().enumerate() {
        if [
            "token",
            "secret",
            "password",
            "passwd",
            "credential",
            "credentials",
            "apikey",
            "privatekey",
            "accesskey",
        ]
        .contains(part)
        {
            return true;
        }
        if ["api", "private", "access"].contains(part) && parts.get(i + 1) == Some(&"key") {
            return true;
        }
    }
    false
}
#[test]
fn static_fixture_names() {
    assert!(credential_name("FIXTURE_TOKEN", false));
    assert!(!credential_name("unrelated", false));
    assert!(credential_name("FIXTURE_ACCESS_KEY", false));
}
