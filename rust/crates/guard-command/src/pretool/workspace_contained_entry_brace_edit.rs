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
/// `xargs` or a wrapper, and the command holds a brace the shell expands.
/// The raw command text is read as well as each segment's: a segment the
/// parser rebuilt from `find -exec` arguments may no longer show the brace.
pub(super) fn expands_braces_into_an_edit(
    model: &crate::CanonicalCommandV1,
    command_text: Option<&str>,
) -> bool {
    let runs_an_editor = model.segments.iter().any(|segment| {
        segment
            .wrapper_chain
            .iter()
            .chain(segment.executable.iter())
            .chain(&segment.tokens)
            .any(|word| names_an_editor(word))
    }) || command_text
        .into_iter()
        .chain([model.normalized_text.as_str()])
        .any(text_names_an_editor);
    runs_an_editor
        && (command_text.is_some_and(holds_brace_expansion)
            || crate::pretool::screen_trace::step("wc_entry_brace_edit:39") || holds_brace_expansion(&model.normalized_text)
            || crate::pretool::screen_trace::step("wc_entry_brace_edit:40") || model
                .segments
                .iter()
                .any(|segment| holds_brace_expansion(&segment.text)))
}

/// Whether `word` runs an editor, or is a brace word such as `{sed,-i}` one
/// of whose alternatives may name one. The second test is loose on purpose:
/// it only adds review candidates.
fn names_an_editor(word: &str) -> bool {
    EDITORS.contains(&super::super::super::executable_basename(word))
        || crate::pretool::screen_trace::step("wc_entry_brace_edit:51") || (holds_brace_expansion(word) && EDITORS.iter().any(|editor| word.contains(editor)))
}

/// Whether any shell word of `text` names an editor. The parser's segments
/// can leave out a program `find -exec` runs, so the issued text is read too;
/// quotes are dropped from each word, which only adds review candidates.
fn text_names_an_editor(text: &str) -> bool {
    text.split(|ch: char| ch.is_whitespace() || ";&|()<>`".contains(ch))
        .map(|word| word.trim_matches(|ch| ch == '\'' || ch == '"'))
        .any(names_an_editor)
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
/// through unchanged. Separators do not close a group: bash still expands
/// `{d,$(echo a b)}`, and a non-breaking space is part of a word. Reading a
/// spaced `{ a, b }` or a `${...}` with a comma as an expansion only keeps a
/// review.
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
                // Bash drops an unquoted backslash-newline before expansion.
                if chars.next() == Some('\n') {
                    continue;
                }
            }
            (None, '{') => open.push(false),
            (None, '}') => {
                if open.pop() == Some(true) {
                    crate::pretool::screen_trace::step("wc_entry_brace_edit:107");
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
            (None, _) => {}
        }
        previous = ch;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::{holds_brace_expansion, names_an_editor, text_names_an_editor};

    #[test]
    fn a_brace_word_that_may_name_an_editor_is_a_candidate() {
        for word in ["sed", "/usr/bin/gsed", "perl", "{sed,-i}", "{x,perl}"] {
            assert!(names_an_editor(word), "{word}");
        }
        for word in ["cat", "{a,b}", "sedate", "notes.txt"] {
            assert!(!names_an_editor(word), "{word}");
        }
    }

    #[test]
    fn the_issued_text_names_an_editor_that_find_runs() {
        for text in [
            "find src -type f -exec sed -i '' {d,README.md} {} +",
            "find . -exec 'perl' -pi -e 1 {} ;",
            "ls|gsed -n p",
        ] {
            assert!(text_names_an_editor(text), "{text}");
        }
        for text in ["find src -type f -exec cat {} +", "echo sedate"] {
            assert!(!text_names_an_editor(text), "{text}");
        }
    }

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
            "perl -pi -e 's/a/b/' file{1.\\\n.3}.txt",
            "sed -i {d,$(echo README.md)} notes.txt",
            "sed -i {d,$((1+2))} notes.txt",
            "sed -i {d,${x:-a b}} notes.txt",
            "sed -i {d,README\u{a0}.md} notes.txt",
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
