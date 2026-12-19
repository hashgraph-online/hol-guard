//! A read of a file named like a credential store stays at review.
//!
//! The workspace sandbox withholds a fixed set of credential paths (`.env`,
//! `*.key`, `.npmrc` and the like). Guard's read review also holds files
//! whose names say they carry a token or a secret, such as
//! `brand-github-token.txt` or `secrets/prod.yaml`. Those are not on the
//! sandbox's list, so routing the review into the sandbox would let the
//! contained run open the file the review was holding.
use crate::pretool::workspace_contained::links::glob::{pattern, shell_words};
use crate::CanonicalCommandV1;
use std::path::Path;

/// Whether any operand of the command names an existing file or folder whose
/// name marks it as a credential store. Only operands that exist under the
/// working directory count, so a search pattern such as `token` does not.
pub(super) fn names_credential_path(model: &CanonicalCommandV1, cwd: &Path) -> bool {
    let literal = model.segments.iter().any(|segment| {
        segment.arguments.iter().any(|argument| {
            let value = argument
                .strip_prefix('-')
                .and_then(|flag| flag.split_once('=').map(|(_, value)| value))
                .unwrap_or(argument);
            !pattern(value) && credential_operand(value, cwd)
        })
    });
    literal
        || shell_patterns(&model.normalized_text)
            .is_none_or(|words| words.iter().any(|word| credential_pattern(word, cwd)))
}

/// Whether a word the shell expands reaches a credential store. A wildcard
/// reaches the command as the entries it matches, so each entry is checked.
/// When the expansion cannot be read in full, or the word is a brace list,
/// the targets are unknown and the review stays.
fn credential_pattern(word: &str, cwd: &Path) -> bool {
    if brace_list(word) {
        return true;
    }
    // An absolute pattern under the working directory, as an agent writes
    // with the full workspace path, expands the same entries as its
    // relative spelling. Any other absolute pattern stays unknown.
    let root = std::fs::canonicalize(cwd).ok();
    let relative = [Some(cwd), root.as_deref()]
        .into_iter()
        .flatten()
        .find_map(|base| Path::new(word).strip_prefix(base).ok())
        .and_then(Path::to_str)
        .filter(|rest| !rest.is_empty());
    match shell_words(relative.unwrap_or(word), cwd) {
        Some(words) => words.iter().any(|word| credential_operand(word, cwd)),
        None => true,
    }
}

/// The words of `text` the shell expands into file names: written wholly
/// unquoted, holding a wildcard or a brace list, and free of any other
/// expansion. A quoted pattern reaches the program as written, as a search
/// pattern or a program does, so it is not one. A heredoc body is program
/// text, so the scan stops at the first `<<`. `None` when a word mixes quoted
/// text with an unquoted wildcard, as `"docs"/*` does: the shell still expands
/// it, and its targets are not read here, so the review stays.
fn shell_patterns(text: &str) -> Option<Vec<String>> {
    let mut found = Vec::new();
    let mut word = Word::default();
    let mut characters = text.chars().peekable();
    while let Some(character) = characters.next() {
        match character {
            '\'' | '"' => {
                word.quoted = true;
                for inner in characters.by_ref() {
                    if inner == character {
                        break;
                    }
                }
            }
            '\\' => {
                word.quoted = true;
                characters.next();
            }
            '<' if characters.peek() == Some(&'<') => break,
            c if c.is_whitespace() || matches!(c, ';' | '&' | '|' | '(' | ')' | '<' | '>') => {
                word.finish(&mut found)?;
            }
            c => {
                word.wildcard |= matches!(c, '*' | '?' | '[' | '{');
                word.text.push(c);
            }
        }
    }
    word.finish(&mut found)?;
    Some(found)
}

#[derive(Default)]
struct Word {
    text: String,
    quoted: bool,
    wildcard: bool,
}

impl Word {
    fn finish(&mut self, found: &mut Vec<String>) -> Option<()> {
        let word = std::mem::take(self);
        let text = word.text;
        // `[` and `[[` are the test command, and a URL's `?` starts its query.
        if text.contains(['$', '`'])
            || text.contains("://")
            || matches!(text.as_str(), "[" | "[[" | "]" | "]]")
            || !(pattern(&text) || brace_list(&text))
        {
            return Some(());
        }
        if word.quoted {
            return (!word.wildcard).then_some(());
        }
        // `--include=*.ts` is one word to the shell; it names no file, so the
        // expansion passes it through unchanged.
        found.push(text);
        Some(())
    }
}

/// A brace list such as `token.{txt,md}` or `{1..3}` that the shell turns
/// into several names. `{}` alone, as `find -exec` passes it, is not one, and
/// a word with whitespace is quoted program text rather than a path.
fn brace_list(value: &str) -> bool {
    value != "{}"
        && !value.contains(char::is_whitespace)
        && value.split_once('{').is_some_and(|(_, rest)| {
            rest.split_once('}')
                .is_some_and(|(inner, _)| inner.contains(',') || inner.contains(".."))
        })
}

fn credential_operand(value: &str, cwd: &Path) -> bool {
    if value.is_empty() || value.starts_with('-') {
        return false;
    }
    let path = Path::new(value);
    let resolved = if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    };
    let Ok(real) = std::fs::canonicalize(&resolved) else {
        return false;
    };
    let root = std::fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
    // The name screen reads the path below the workspace, so a credential
    // word in a parent directory's name does not count, and a tracked,
    // secret-free document named for a feature is read like any other file,
    // exactly as the read review treats it.
    let named = |candidate: &Path| guard_secure_fs::credential_named_path(candidate);
    (named(resolved.strip_prefix(cwd).unwrap_or(&resolved))
        || named(real.strip_prefix(&root).unwrap_or(&real)))
        && !crate::pretool::search_scope_tracked::names::tracked_document(&real, cwd.to_str())
}
