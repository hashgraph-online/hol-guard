//! Names an array subscript or a substring offset sets.
//!
//! Bash evaluates both as arithmetic, where `NAME=6` and `NAME++` store a new
//! value: `test -v a[n=6]` and `${x:n=6}` leave `n` holding `6`.

/// Whether an open bracket or `${` form in `text` holds `name` with an
/// arithmetic assignment beside it. An option such as `--name` in front of a
/// bracket is outside it and sets nothing.
pub(super) fn sets(text: &str, name: &str) -> bool {
    text.match_indices(name).any(|(at, _)| {
        let (before, after) = (&text[..at], &text[at + name.len()..]);
        let in_name = |c: char| c.is_ascii_alphanumeric() || c == '_';
        !before.ends_with(in_name)
            && !after.starts_with(in_name)
            && (subscripted(before) || open(before, "[", ']') || open(before, "${", '}'))
            && (stores(after.trim_start()) || steps(before.trim_end()))
    })
}

/// Whether `before` opens an array subscript anywhere. Where that subscript
/// ends depends on quotes this scan does not follow, as in `a["]"+(n=6)]`, so
/// everything behind it is read as inside.
fn subscripted(before: &str) -> bool {
    before.match_indices('[').any(|(at, _)| {
        before[..at]
            .chars()
            .next_back()
            .is_some_and(|c| !c.is_whitespace() && !matches!(c, '.' | '[' | '"' | '\''))
    })
}

/// Whether `opens` is still unclosed at the end of `before`. A `closes` with
/// nothing open is a plain character and hides no later opening.
fn open(before: &str, opens: &str, closes: char) -> bool {
    let mut depth = 0_usize;
    for (at, character) in before.char_indices() {
        if before[at..].starts_with(opens) {
            depth += 1;
        } else if character == closes {
            depth = depth.saturating_sub(1);
        }
    }
    depth > 0
}

/// Whether an operator that stores into the name on its left comes first.
fn stores(after: &str) -> bool {
    if after.starts_with("++") || after.starts_with("--") {
        return true;
    }
    let operator = after.trim_start_matches(['+', '-', '*', '/', '%', '<', '>', '&', '^', '|']);
    operator.starts_with('=') && !operator.starts_with("==") && !operator.starts_with("=~")
}

fn steps(before: &str) -> bool {
    before.ends_with("++") || before.ends_with("--")
}

#[cfg(test)]
mod tests {
    use super::sets;

    #[test]
    fn an_arithmetic_assignment_in_a_subscript_sets_the_name() {
        for text in [
            "test -v a[n=6]",
            "test -v 'a[ n = 6 ]'",
            "test -v a[n+=6]",
            "test -v a[n<<=1]",
            "test -v a[n++]",
            "test -v a[--n]",
            "echo ${x:n=6}",
            "test -v 'a[b[0]+(n=6)]'",
            // A closing bracket that is only a character closes nothing.
            "test -v \"]\" -o -v a[n=6]",
            "test -v ] -o -v a[n=6]",
            "test -v a[\"]\"+(n=6)]",
            "echo } ${x:n=6}",
        ] {
            assert!(sets(text, "n"), "{text}");
        }
    }

    #[test]
    fn a_name_that_is_only_read_or_compared_is_not_set() {
        for text in [
            "test -v a[n]",
            "[ -n docs ]",
            "jq '.[] | select(.n == 1) | .n'",
            "test -v a[min=6]",
            "make n=6",
            "gh api --n ${x}",
            "ls [ab] n=6",
        ] {
            assert!(!sets(text, "n"), "{text}");
        }
    }
}
