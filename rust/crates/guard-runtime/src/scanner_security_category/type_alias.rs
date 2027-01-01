//! Static TypeScript declaration recognition; does not interpret code.
fn blanks(s: &str) -> &str {
    s.trim_start_matches([' ', '\t'])
}
fn required_blanks(s: &str) -> Option<&str> {
    let rest = blanks(s);
    (rest.len() < s.len()).then_some(rest)
}
fn token<'a>(s: &'a str, word: &str) -> Option<&'a str> {
    required_blanks(s.strip_prefix(word)?)
}
fn ident(s: &str) -> Option<&str> {
    let mut bytes = s.bytes();
    let first = bytes.next()?;
    if !(first.is_ascii_alphabetic() || matches!(first, b'_' | b'$')) {
        return None;
    }
    let count = 1 + bytes
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'$'))
        .count();
    Some(&s[count..])
}
fn mode(s: &str) -> Option<&str> {
    let quote = *s.as_bytes().first()?;
    if !matches!(quote, b'\'' | b'"') {
        return None;
    }
    for mode in ["read-only", "workspace-write", "danger-full-access"] {
        if let Some(rest) = s[1..].strip_prefix(mode) {
            if rest.as_bytes().first() == Some(&quote) {
                return Some(&rest[1..]);
            }
        }
    }
    None
}
pub fn is_sandbox_mode_type_alias(line: &str) -> bool {
    let line = line.strip_suffix('\r').unwrap_or(line);
    let mut rest = blanks(line);
    if let Some(tail) = token(rest, "export") {
        rest = tail;
    }
    let Some(tail) = token(rest, "type")
        .and_then(ident)
        .map(blanks)
        .and_then(|s| s.strip_prefix('='))
        .map(blanks)
        .and_then(mode)
    else {
        return false;
    };
    rest = blanks(tail);
    let mut count = 1;
    while let Some(tail) = rest.strip_prefix('|') {
        let Some(tail) = mode(blanks(tail)) else {
            return false;
        };
        count += 1;
        if count > 3 {
            return false;
        }
        rest = blanks(tail);
    }
    if let Some(tail) = rest.strip_prefix(';') {
        rest = blanks(tail);
    }
    count >= 2 && rest.is_empty()
}
#[test]
fn only_complete_declarations_qualify() {
    assert!(is_sandbox_mode_type_alias(
        "export type X = 'read-only' | 'workspace-write';"
    ));
    assert!(!is_sandbox_mode_type_alias("type X = 'read-only';"));
    assert!(!is_sandbox_mode_type_alias(
        "type X = 'read-only' | 'workspace-write'; // outside declaration"
    ));
}
