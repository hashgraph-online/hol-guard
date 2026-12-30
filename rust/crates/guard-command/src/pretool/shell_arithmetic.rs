//! Arithmetic expansion (`$((...))`, `$[...]`) in a step's text, and whether
//! it can change shell state that a later step reads.

/// Whether the text runs an arithmetic expansion (`$((...))` or `$[...]`),
/// which can assign a variable. Text inside single quotes or behind a
/// backslash is printed as written and runs nothing; double quotes still
/// expand. ANSI-C quoting (`$'...'`) expands nothing either and ends at its
/// first quote that no backslash escapes. `$$` is the shell's process id, so
/// a quote after it opens a plain single-quoted string.
#[cfg(test)]
fn runs_arithmetic(text: &str) -> bool {
    any_arithmetic_body(text, |_| true)
}

/// Whether arithmetic in `text` can assign (`$((PATH=10))`, `$((i++))`), so
/// a later step sees it. A plain expansion such as `$(( (1 + 1) * 2 ))` only
/// computes. A prompt expansion counts too: `${x@P}` runs every substitution
/// the value holds, `x='$(make)'` included, which no reader of the step sees.
pub(super) fn arithmetic_assigns(text: &str) -> bool {
    any_arithmetic_body(text, body_assigns)
}

/// The close of an expansion that reads its value as a prompt.
const PROMPT: &[u8] = b"@P}";

/// Whether `reads` accepts the body of any arithmetic expansion the shell
/// runs in `text`, or `text` expands a value as a prompt. Each expansion is
/// read only to its own close, so text after it -- a later `git log
/// --oneline`, a `--format=%H` -- is left to the step that owns it.
fn any_arithmetic_body(text: &str, reads: impl Fn(&str) -> bool) -> bool {
    let bytes = text.as_bytes();
    let (mut single, mut double, mut index) = (false, false, 0);
    // Parameter expansions open at `index`.
    let mut open_expansions = 0usize;
    while index < bytes.len() {
        match bytes[index] {
            b'$' if !single && bytes.get(index + 1) == Some(&b'$') => index += 1,
            b'$' if !single && !double && bytes.get(index + 1) == Some(&b'\'') => {
                index = ansi_c_close(bytes, index + 2);
            }
            b'\'' if !double => single = !single,
            b'"' if !single => double = !double,
            b'\\' if !single => index += 1,
            b'@' if open_expansions > 0 && bytes[index..].starts_with(PROMPT) => return true,
            b'}' if !single => open_expansions = open_expansions.saturating_sub(1),
            b'$' if !single && bytes.get(index + 1) == Some(&b'{') => open_expansions += 1,
            b'$' if !single => {
                if let Some((open, body)) = arithmetic_body(&text[index..]) {
                    if reads(body) || body.as_bytes().windows(3).any(|at| at == PROMPT) {
                        return true;
                    }
                    index += open + body.len();
                }
            }
            _ => {}
        }
        index += 1;
    }
    false
}

/// The index of the quote that closes an ANSI-C string whose text starts at
/// `index`. A backslash escapes the byte after it, so `$'\''` holds a quote.
/// An unclosed string reaches the end of the text, which the shell rejects.
fn ansi_c_close(bytes: &[u8], mut index: usize) -> usize {
    while index < bytes.len() && bytes[index] != b'\'' {
        if bytes[index] == b'\\' {
            index += 1;
        }
        index += 1;
    }
    index
}

/// The arithmetic expansion opening `rest`: the width of its opener and the
/// body up to its own close. `$((` counts parentheses, so a nested `(1 + 1)`
/// does not end it; an unclosed expansion reads to the end of the text.
fn arithmetic_body(rest: &str) -> Option<(usize, &str)> {
    if let Some(inner) = rest.strip_prefix("$((") {
        let mut depth = 2usize;
        for (offset, character) in inner.char_indices() {
            match character {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some((3, &inner[..offset]));
                    }
                }
                _ => {}
            }
        }
        return Some((3, inner));
    }
    let inner = rest.strip_prefix("$[")?;
    match inner.find(']') {
        Some(end) => Some((2, &inner[..end])),
        None => Some((2, inner)),
    }
}

/// Whether an arithmetic body can assign: an `=` that is not a comparison
/// (`==`, `!=`, `<=`, `>=`, while `<<=` and `>>=` do assign), an increment
/// or decrement, or anything but numbers (`10`, `0x1f`) and operators. Bash evaluates the
/// value a name holds (`$((x))`) or an expansion yields (`$(($x))`) as an
/// expression in turn, so `x=PATH=10` assigns through it.
fn body_assigns(body: &str) -> bool {
    let constant = |word: &str| {
        let hex = word.strip_prefix("0x").or_else(|| word.strip_prefix("0X"));
        hex.is_some_and(|hex| !hex.is_empty() && hex.bytes().all(|byte| byte.is_ascii_hexdigit()))
            || word.bytes().all(|byte| byte.is_ascii_digit())
    };
    if !body
        .split(|character| " \t\n+-*/%()<>=!&|^~?:,".contains(character))
        .all(constant)
    {
        return true;
    }
    let bytes = body.as_bytes();
    (0..bytes.len()).any(|index| {
        let before = |back: usize| index.checked_sub(back).map(|at| bytes[at]);
        match bytes[index] {
            b'+' | b'-' => bytes.get(index + 1) == Some(&bytes[index]),
            b'=' => {
                bytes.get(index + 1) != Some(&b'=')
                    && !matches!(before(1), Some(b'=' | b'!'))
                    && !(matches!(before(1), Some(b'<' | b'>')) && before(2) != before(1))
            }
            _ => false,
        }
    })
}

#[cfg(test)]
mod tests {
    /// Arithmetic runs where the shell expands it: bare or in double quotes, not
    /// in single quotes or behind a backslash.
    #[test]
    fn arithmetic_is_read_where_the_shell_runs_it() {
        for text in [
            "echo $((PATH=10))",
            "echo \"$((PATH=10))\"",
            "echo $[PATH=10]",
            "echo \"it's\" $((PATH=10))",
            "echo $'\\'' $((PATH=10))",
            "echo \"$'\" $((PATH=10))",
            "echo $$'\\'$((PATH=1)); last -n 1",
            "echo \"$$\"$((PATH=1))",
        ] {
            assert!(super::runs_arithmetic(text), "{text}");
        }
        for text in [
            "echo '$((PATH=10))'",
            "echo \\$((PATH=10))",
            "echo $PATH",
            "echo '$((PATH=1))' $'x'",
            "echo $'$((PATH=1))'",
            "echo $'\\'$((PATH=1))'",
        ] {
            assert!(!super::runs_arithmetic(text), "{text}");
        }
    }

    /// `${x@P}` runs what the value of `x` holds, wherever the shell expands it.
    #[test]
    fn a_prompt_expansion_runs_the_value() {
        for text in [
            r#"echo "${x@P}""#,
            "echo ${x@P}",
            r#"echo "${list[@]@P}""#,
            r#"echo "${y:-${x@P}}""#,
            r#"git log "${1@P}""#,
            "echo $(( ${x@P} ))",
        ] {
            assert!(super::arithmetic_assigns(text), "{text}");
        }
        for text in [
            "echo '${x@P}'",
            r"echo \${x} user@Portal",
            r#"echo "${x@Q}" "${x}@P""#,
            "echo me@P}",
            r"echo \${x@P}",
            r#"echo "${x}@P}""#,
        ] {
            assert!(!super::arithmetic_assigns(text), "{text}");
        }
    }

    /// Only a body of numbers and operators leaves a later step alone. The
    /// body ends at its own close, so an option or a `name=value` in the rest of
    /// the step is the step's own text, not arithmetic.
    #[test]
    fn only_assigning_arithmetic_changes_later_steps() {
        for text in [
            "cat package.json $((PATH=10))",
            "echo $((x+=1))",
            "echo $((i++))",
            "echo $[PATH=10]",
            "echo $((x<<=1))",
            "echo $((1 == 2)) $((PATH=10))",
            "echo $((x)) done",
            "echo $(($x))",
            "echo $[x]",
            "echo $(($(id -u) + 1))",
            "echo $((x10 + 0x))",
            "echo $((0x1g))",
            "echo $((0x10=1))",
        ] {
            assert!(super::arithmetic_assigns(text), "{text}");
        }
        for text in [
            "sleep $(( (1 + 1) * 2 ))",
            "echo $((0x10 + 0XfF))",
            "echo $((1 == 2)) $((3 <= 4)) $((5 != 6)) $[7 >= 8]",
            "echo '$((PATH=10))'",
            "timeout $((60 * 2)) git fetch --all",
            "git log -n $((5)) --format=%H",
            "echo '$((PATH=1))' $'x'",
        ] {
            assert!(!super::arithmetic_assigns(text), "{text}");
        }
    }
}
