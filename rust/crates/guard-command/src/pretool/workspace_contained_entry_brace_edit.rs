//! An editor command whose words the shell rewrites by brace expansion keeps
//! its review on the contained entry route.
//!
//! `sed -i '' {d,README.md} FILE` reaches `sed` as `d README.md FILE`: the
//! expansion turns one word into a script that deletes every line and a file
//! the command never names as written. The classifier route refuses such a
//! `sed` through its script screen; contained entry runs commands as issued
//! and never reads the script, so the expansion is screened here instead.
//!
//! The screen does not try to tell an in-place edit from a read. Abbreviated
//! long options, Perl's numeric switch clusters and flags the expansion itself
//! produces (`sed {-i,-n}`) all make an edit, so any `sed`, `gsed` or `perl`
//! segment with an expanding brace keeps the review it already had.

/// Programs whose arguments the brace screen reads.
const EDITORS: [&str; 3] = ["sed", "gsed", "perl"];

/// Whether a segment runs an editor, directly or through `find -exec`,
/// `xargs` or a wrapper, and its text holds a brace the shell expands.
pub(super) fn expands_braces_into_an_edit(model: &crate::CanonicalCommandV1) -> bool {
    model.segments.iter().any(|segment| {
        segment
            .wrapper_chain
            .iter()
            .chain(segment.executable.iter())
            .chain(&segment.tokens)
            .any(|word| EDITORS.contains(&super::super::super::executable_basename(word)))
            && holds_brace_expansion(&segment.text)
    })
}

#[derive(Clone, Copy, PartialEq)]
enum Quote {
    Single,
    Double,
    /// `$'...'`, where a backslash escapes the next character, `'` included.
    AnsiC,
}

/// Whether `text` holds an unquoted `{a,b}` or `{1..3}` the shell expands,
/// at any nesting depth. `{}` and a brace with no comma or range inside pass
/// through unchanged. A `${...}` parameter expansion that holds a comma reads
/// as an expansion too, which only keeps a review.
fn holds_brace_expansion(text: &str) -> bool {
    let mut quote = None::<Quote>;
    // One entry per open brace: whether a comma or range was seen at its level.
    let mut open: Vec<bool> = Vec::new();
    let mut previous = '\0';
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        match (quote, ch) {
            (Some(Quote::Single), '\'')
            | (Some(Quote::Double), '"')
            | (Some(Quote::AnsiC), '\'') => quote = None,
            (Some(Quote::Double | Quote::AnsiC), '\\') => {
                chars.next();
            }
            (Some(_), _) => {}
            (None, '$') if chars.peek() == Some(&'\'') => {
                chars.next();
                quote = Some(Quote::AnsiC);
            }
            (None, '\'') => quote = Some(Quote::Single),
            (None, '"') => quote = Some(Quote::Double),
            (None, '\\') => {
                chars.next();
            }
            (None, '{') => open.push(false),
            (None, '}') => {
                if open.pop() == Some(true) {
                    return true;
                }
            }
            (None, ',') => {
                if let Some(top) = open.last_mut() {
                    *top = true;
                }
            }
            (None, '.') if previous == '.' => {
                if let Some(top) = open.last_mut() {
                    *top = true;
                }
            }
            (None, _) if ch.is_whitespace() || ";&|()<>".contains(ch) => open.clear(),
            (None, _) => {}
        }
        previous = ch;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::holds_brace_expansion;

    #[test]
    fn an_unquoted_list_or_range_expands_at_any_depth() {
        for text in [
            "find src -type f -exec sed -i '' {d,README.md} {} +",
            "sed -i {s/a/b/,README.md} notes.txt",
            "perl -pi -e 's/a/b/' file{1..3}.txt",
            "perl -0777pi -e 's/a/b/' file{1..3}.txt",
            "sed -i 's/a/b/' src/{a,b}.rs",
            "sed {-i,-n} d notes.txt",
            "sed -{i,n} d notes.txt",
            "sed -i.bak {d,src/a{}} src/b.txt",
            "sed -i {d,README{.md}} notes.txt",
            "sed -i -e $'s/\\'//' {x,README.md} file",
        ] {
            assert!(holds_brace_expansion(text), "{text}");
        }
    }

    #[test]
    fn quoted_escaped_and_empty_braces_do_not_expand() {
        for text in [
            "find src -type f -exec sed -i 's/a/b/' {} +",
            "sed -i 's|{a,b}|{c}|' notes.txt",
            "sed -i \"s/{x,y}/z/\" notes.txt",
            "sed -i '/^{$/d' notes.txt",
            "perl -pi -e 's/\\{a,b\\}/c/' notes.txt",
            "sed -i 's/a/b/' \\{a,b\\}.txt",
            "sed -i $'s/{a,b}/c/' notes.txt",
            "sed -i 's/a/b/' notes{}.txt",
        ] {
            assert!(!holds_brace_expansion(text), "{text}");
        }
    }
}
