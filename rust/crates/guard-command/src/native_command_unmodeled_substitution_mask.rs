//! The substitution body as the parameter-name check reads it.

/// `inner` with the text inside single quotes masked, and a `$` that the
/// closing `"` of a double-quoted run follows, which is a character too.
/// Everything else, double-quoted expansions included, stays as written.
pub(super) fn single_quoted_masked(inner: &str) -> String {
    let chars: Vec<char> = inner.chars().collect();
    let (mut single, mut double) = (false, false);
    let mut out = String::with_capacity(inner.len());
    let mut index = 0;
    while let Some(&character) = chars.get(index) {
        index += 1;
        if single {
            single = character != '\'';
            out.push(if single { '_' } else { character });
            continue;
        }
        match character {
            // A backslash outside single quotes keeps the next character
            // from opening or closing anything.
            '\\' => {
                out.push(character);
                if let Some(&escaped) = chars.get(index) {
                    out.push(escaped);
                    index += 1;
                }
                continue;
            }
            '\'' if !double => single = true,
            '"' => double = !double,
            '$' if double && chars.get(index) == Some(&'"') => {
                out.push('_');
                continue;
            }
            _ => {}
        }
        out.push(character);
    }
    out
}
