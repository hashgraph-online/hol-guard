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

/// Whether an unquoted wildcard or brace list in the shell script `text` could
/// expand to a credential store, reading patterns against the workspace the
/// script starts in. A pattern whose targets are unknown counts as one.
pub(super) fn script_patterns_reach_credential(text: &str, workspace: &Path) -> bool {
    shell_patterns(text)
        .is_none_or(|words| words.iter().any(|word| credential_pattern(word, workspace)))
}

/// Whether a word the shell expands reaches a credential store. A wildcard
/// reaches the command as the entries it matches, so each entry is checked.
/// When the expansion cannot be read in full, or the word is a brace list,
/// the targets are unknown and the review stays.
fn credential_pattern(word: &str, cwd: &Path) -> bool {
    if brace_list(word) {
        return true;
    }
    // Every entry of a lent folder was looked at, and none is private.
    if crate::contained_box_view::lends(word) {
        return false;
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
/// text and is skipped, but a command substitution inside double quotes is
/// scanned as the command it runs. `None` when a word mixes quoted text with
/// an unquoted wildcard, as `"docs"/*` does, or when the text cannot be read
/// with confidence: the targets are then unknown, so the review stays.
fn shell_patterns(text: &str) -> Option<Vec<String>> {
    let chars: Vec<char> = text.chars().collect();
    let mut scan = Scan {
        chars: &chars,
        at: 0,
        found: Vec::new(),
        heredocs: Vec::new(),
    };
    scan.run()?;
    Some(scan.found)
}

struct Scan<'a> {
    chars: &'a [char],
    at: usize,
    found: Vec<String>,
    /// Heredocs opened on the current line: delimiter, `<<-`, quoted.
    heredocs: Vec<(String, bool, bool)>,
}

fn separator(c: char) -> bool {
    c.is_whitespace() || matches!(c, ';' | '&' | '|' | '(' | ')' | '<' | '>' | '`')
}

impl Scan<'_> {
    fn next(&mut self) -> Option<char> {
        let c = self.chars.get(self.at).copied();
        self.at += 1;
        c
    }

    fn peek(&self, offset: usize) -> Option<char> {
        self.chars.get(self.at + offset).copied()
    }

    fn run(&mut self) -> Option<()> {
        let mut word = Word::default();
        while let Some(c) = self.next() {
            match c {
                '\'' => {
                    word.quoted = true;
                    while self.next()? != '\'' {}
                }
                '"' => {
                    word.quoted = true;
                    self.double_quoted()?;
                }
                '\\' => {
                    word.quoted = true;
                    self.next();
                }
                '#' if word.text.is_empty() && !word.quoted => {
                    while self.peek(0).is_some_and(|c| c != '\n') {
                        self.at += 1;
                    }
                }
                // A here-string's word is not a file name; scanning goes on.
                '<' if self.peek(0) == Some('<') && self.peek(1) == Some('<') => {
                    word.finish(&mut self.found)?;
                    self.at += 2;
                }
                '<' if self.peek(0) == Some('<') => {
                    word.finish(&mut self.found)?;
                    self.at += 1;
                    self.heredoc()?;
                }
                '\n' => {
                    word.finish(&mut self.found)?;
                    self.bodies()?;
                }
                c if separator(c) => word.finish(&mut self.found)?,
                c => {
                    word.wildcard |= matches!(c, '*' | '?' | '[' | '{');
                    word.text.push(c);
                }
            }
        }
        word.finish(&mut self.found)
    }

    /// Skips a double-quoted span. A backslash escapes the next character,
    /// and `$(...)` or a backtick runs a command whose words are scanned.
    fn double_quoted(&mut self) -> Option<()> {
        loop {
            match self.next()? {
                '"' => return Some(()),
                '\\' => {
                    self.next()?;
                }
                '$' if self.peek(0) == Some('(') => {
                    self.at += 1;
                    let mut depth = 1;
                    let mut body = String::new();
                    loop {
                        let c = self.next()?;
                        match c {
                            '(' => depth += 1,
                            ')' => depth -= 1,
                            _ => {}
                        }
                        if depth == 0 {
                            break;
                        }
                        body.push(c);
                    }
                    self.found.extend(shell_patterns(&body)?);
                }
                '`' => {
                    let mut body = String::new();
                    loop {
                        match self.next()? {
                            '`' => break,
                            '\\' => body.push(self.next()?),
                            c => body.push(c),
                        }
                    }
                    self.found.extend(shell_patterns(&body)?);
                }
                _ => {}
            }
        }
    }

    /// Reads a heredoc's delimiter; its body starts on the next line.
    fn heredoc(&mut self) -> Option<()> {
        let strip = self.peek(0) == Some('-');
        if strip {
            self.at += 1;
        }
        while matches!(self.peek(0), Some(' ' | '\t')) {
            self.at += 1;
        }
        let mut delimiter = String::new();
        let mut quoted = false;
        while let Some(c) = self.peek(0).filter(|c| !separator(*c)) {
            self.at += 1;
            match c {
                '\'' | '"' => {
                    quoted = true;
                    loop {
                        match self.next()? {
                            q if q == c => break,
                            q => delimiter.push(q),
                        }
                    }
                }
                '\\' => {
                    quoted = true;
                    delimiter.push(self.next()?);
                }
                c => delimiter.push(c),
            }
        }
        if delimiter.is_empty() {
            return None;
        }
        self.heredocs.push((delimiter, strip, quoted));
        Some(())
    }

    /// Skips the bodies of the heredocs opened on the line just ended. An
    /// unquoted delimiter's body still runs command substitutions, which are
    /// not read here, so one holding `$(` or a backtick keeps the review, as
    /// does a body with no terminator line: a `<<` that opened no heredoc,
    /// such as a shift in `$((1<<2))`, would otherwise hide the rest.
    fn bodies(&mut self) -> Option<()> {
        for (delimiter, strip, quoted) in std::mem::take(&mut self.heredocs) {
            loop {
                if self.at >= self.chars.len() {
                    return None;
                }
                let start = self.at;
                let end = self.chars[start..]
                    .iter()
                    .position(|c| *c == '\n')
                    .map_or(self.chars.len(), |n| start + n);
                let text: String = self.chars[start..end].iter().collect();
                self.at = end + 1;
                let line = if strip {
                    text.trim_start_matches('\t')
                } else {
                    text.as_str()
                };
                if line == delimiter {
                    break;
                }
                if !quoted && (line.contains("$(") || line.contains('`')) {
                    return None;
                }
            }
        }
        Some(())
    }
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

pub(super) fn credential_operand(value: &str, cwd: &Path) -> bool {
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

#[cfg(test)]
mod scan_tests {
    use super::shell_patterns;

    fn words(text: &str) -> Option<Vec<String>> {
        shell_patterns(text)
    }

    #[test]
    fn every_expanded_word_is_read_past_heredocs_quotes_and_comments() {
        let found = |text: &str| words(text).unwrap_or_else(|| panic!("{text}"));
        assert_eq!(found("cat <<< x docs/*.tx?"), ["docs/*.tx?"]);
        assert_eq!(found("cat <<'EOF'\nhi *\nEOF\ncat docs/*"), ["docs/*"]);
        assert_eq!(found("cat <<-EOF\n\tx *\n\tEOF\ncat docs/*"), ["docs/*"]);
        assert_eq!(found("cat docs/*<<EOF\nx\nEOF"), ["docs/*"]);
        assert_eq!(found("echo \"a\\\" b\" docs/*"), ["docs/*"]);
        assert_eq!(found("# it's a note\ncat docs/*"), ["docs/*"]);
        assert_eq!(found("echo \"$(cat docs/*)\""), ["docs/*"]);
        assert_eq!(found("echo \"`cat docs/*`\""), ["docs/*"]);
        assert_eq!(found("echo `cat docs/*`"), ["docs/*"]);
    }

    #[test]
    fn quoted_patterns_and_heredoc_bodies_are_program_text() {
        for text in [
            "grep -E '(a|b){1,3}' src",
            "rg -g 'src/**' token",
            "find . -name \"*.py\"",
            "echo \"exit=$?\"",
            "python3 - <<'EOF'\nprint(glob('*'))\nEOF",
            "echo $((1<<2))",
        ] {
            assert_eq!(words(text), Some(Vec::new()), "{text}");
        }
    }

    #[test]
    fn text_that_cannot_be_read_keeps_the_review() {
        for text in [
            "cat \"docs\"/*",
            "cat 'unterminated docs/*",
            "cat <<EOF\n$(cat docs/*)\nEOF",
            "echo $((1<<2))\ncat docs/*",
            "cat <<\nx",
        ] {
            assert_eq!(words(text), None, "{text}");
        }
    }
}
