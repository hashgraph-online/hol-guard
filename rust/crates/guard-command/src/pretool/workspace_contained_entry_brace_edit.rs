//! An in-place edit whose words the shell rewrites by brace expansion keeps
//! its review on the contained entry route.
//!
//! `sed -i '' {d,README.md} FILE` reaches `sed` as `d README.md FILE`: the
//! expansion turns one word into a script that deletes every line and a file
//! the command never names as written. The classifier route refuses such a
//! `sed` through its script screen; contained entry runs commands as issued
//! and never reads the script, so the expansion is screened here instead.
//! Only an edit in place is held: a brace in a read-only `sed`, or in any
//! other program, changes nothing the sandbox's journal must restore.

/// Programs that edit files in place when given `-i` or `--in-place`.
const IN_PLACE_EDITORS: [&str; 3] = ["sed", "gsed", "perl"];

/// Whether a segment runs an in-place edit, directly or through `find -exec`,
/// `xargs` or a wrapper, and its text holds a brace the shell expands.
pub(super) fn expands_braces_into_an_edit(model: &crate::CanonicalCommandV1) -> bool {
    model.segments.iter().any(|segment| {
        let words: Vec<&String> = segment
            .wrapper_chain
            .iter()
            .chain(segment.executable.iter())
            .chain(&segment.tokens)
            .collect();
        // Flags are read only after the editor, so `find -iname` is not one.
        words
            .iter()
            .position(|word| {
                IN_PLACE_EDITORS.contains(&super::super::super::executable_basename(word))
            })
            .is_some_and(|at| words[at + 1..].iter().any(|word| edits_in_place(word)))
            && holds_brace_expansion(&segment.text)
    })
}

fn edits_in_place(word: &str) -> bool {
    word == "--in-place"
        || word.starts_with("--in-place=")
        || (word.starts_with("-i") && !word.starts_with("--"))
        // A cluster such as `-pi` or `-ni.bak`.
        || (word.starts_with('-')
            && !word.starts_with("--")
            && word[1..].chars().take_while(char::is_ascii_alphabetic).any(|c| c == 'i'))
}

/// Whether `text` holds an unquoted `{a,b}` or `{1..3}` the shell expands.
/// `{}` and a brace with no comma or range inside pass through unchanged.
fn holds_brace_expansion(text: &str) -> bool {
    let mut quote = None::<char>;
    let mut open = false;
    let mut inner = String::new();
    let mut chars = text.chars();
    while let Some(ch) = chars.next() {
        match (quote, ch) {
            (Some(q), _) if ch == q => quote = None,
            (Some('"'), '\\') => {
                chars.next();
            }
            (Some(_), _) => {}
            (None, '\'' | '"') => quote = Some(ch),
            (None, '\\') => {
                chars.next();
            }
            (None, '{') => {
                open = true;
                inner.clear();
            }
            (None, '}') => {
                if open && (inner.contains(',') || inner.contains("..")) {
                    return true;
                }
                open = false;
                inner.clear();
            }
            (None, _) if ch.is_whitespace() || ";&|()<>".contains(ch) => {
                open = false;
                inner.clear();
            }
            (None, _) => {
                if open {
                    inner.push(ch);
                }
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::{edits_in_place, holds_brace_expansion};

    #[test]
    fn only_an_unquoted_list_or_range_expands() {
        for text in [
            "find src -type f -exec sed -i '' {d,README.md} {} +",
            "sed -i {s/a/b/,README.md} notes.txt",
            "perl -pi -e 's/a/b/' file{1..3}.txt",
            "sed -i 's/a/b/' src/{a,b}.rs",
        ] {
            assert!(holds_brace_expansion(text), "{text}");
        }
        for text in [
            "find src -type f -exec sed -i 's/a/b/' {} +",
            "sed -i 's|{a,b}|{c}|' notes.txt",
            "sed -i \"s/{x,y}/z/\" notes.txt",
            "sed -i '/^{$/d' notes.txt",
            "perl -pi -e 's/\\{a,b\\}/c/' notes.txt",
            "sed -i 's/a/b/' \\{a,b\\}.txt",
        ] {
            assert!(!holds_brace_expansion(text), "{text}");
        }
    }

    #[test]
    fn in_place_flags_are_recognised_in_every_spelling() {
        for word in [
            "-i",
            "-i.bak",
            "-pi",
            "-ni",
            "--in-place",
            "--in-place=.orig",
        ] {
            assert!(edits_in_place(word), "{word}");
        }
        for word in ["-n", "-e", "--expression", "-E", "README.md"] {
            assert!(!edits_in_place(word), "{word}");
        }
    }
}
