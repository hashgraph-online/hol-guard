//! The words of one shell segment, with their quoting.

/// Options whose value is text a person reads, never a file or a command.
const TEXT_OPTIONS: [&str; 10] = [
    "--title",
    "--body",
    "--message",
    "--subject",
    "--description",
    "--notes",
    "--comment",
    "--summary",
    "--reason",
    "-m",
];
/// Parts of the names of `.txt` and `.json` files that a program loads.
const LOADED_NAMES: [&str; 16] = [
    "cmakelists",
    "composer",
    "config",
    "constraint",
    "deno",
    "extension",
    "hook",
    "launch",
    "lock",
    "manifest",
    "mcp",
    "package",
    "plugin",
    "requirement",
    "settings",
    "task",
];
/// What a value only the shell knows, or prose, reads as in a launch alone.
const PLACEHOLDER: &str = "text";

#[derive(Default)]
pub(super) struct Word {
    /// As written.
    pub(super) raw: String,
    /// As written, with each substitution replaced by a plain word.
    pub(super) fixed: String,
    /// Quotes and escapes removed.
    pub(super) value: String,
    /// The command of each substitution.
    pub(super) substitutions: Vec<String>,
    /// Every substitution sits inside double quotes.
    pub(super) quoted_substitutions: bool,
    /// The shell expands something in this word.
    pub(super) expands: bool,
    /// The shell expands a variable in this word.
    variable: bool,
    /// The word is a redirect with its target.
    pub(super) redirect: bool,
    /// Any part of the word is quoted or escaped.
    quoted: bool,
}

/// Whether a program reads `target` as its own settings or dependencies: a
/// file under a hidden directory, or one of the names tools look for.
fn loaded_by_name(target: &str) -> bool {
    let target = target.to_ascii_lowercase();
    let mut parts = target.rsplit('/');
    let name = parts.next().unwrap_or_default();
    name.starts_with('.')
        || parts.any(|part| part.starts_with('.') && !matches!(part, "." | ".."))
        || LOADED_NAMES.iter().any(|loaded| name.contains(loaded))
}

impl Word {
    /// `NAME` of an unquoted `NAME=value` word.
    pub(super) fn assigned_name(&self) -> Option<String> {
        let (name, _) = self.raw.split_once('=')?;
        let plain = !name.is_empty()
            && !name.starts_with(|c: char| c.is_ascii_digit())
            && name.chars().all(|c| c == '_' || c.is_ascii_alphanumeric());
        (plain && !self.redirect).then(|| name.to_owned())
    }

    /// Whether a redirect only sends output to a descriptor, `/dev/null` or
    /// a text file.
    pub(super) fn output_only(&self, suffixes: &[&str]) -> bool {
        if self.expands || self.quoted || !self.substitutions.is_empty() {
            return false;
        }
        let Some(target) = self
            .raw
            .trim_start_matches(|c: char| c.is_ascii_digit() || c == '&')
            .strip_prefix('>')
        else {
            return false;
        };
        let target = target.strip_prefix('>').unwrap_or(target).trim_start();
        if let Some(descriptor) = target.strip_prefix('&') {
            return matches!(descriptor, "1" | "2");
        }
        target == "/dev/null"
            || (!target.is_empty()
                && !target.contains(['*', '?', '[', '{', '|', '>', '<', '&'])
                && suffixes.iter().any(|suffix| target.ends_with(suffix))
                && !loaded_by_name(target))
    }

    /// The word with its text dropped, when it is the prose value of a text
    /// option: written after `option`, or as `--option=value`. `names_file`
    /// tells whether the whole value is the name of a file.
    pub(super) fn prose(
        &self,
        option: Option<&str>,
        names_file: &dyn Fn(&str) -> bool,
    ) -> Option<String> {
        let (name, value) = match option {
            Some(option) if TEXT_OPTIONS.contains(&option) => (None, self.value.as_str()),
            _ => {
                let (name, value) = self.value.split_once('=')?;
                TEXT_OPTIONS
                    .contains(&name)
                    .then_some((Some(name), value))?
            }
        };
        // A path or an `@file` operand is a file the script may open, and a
        // variable can hold a secret. A substitution can complete a path.
        let prose = self.quoted
            && !self.variable
            && self.substitutions.is_empty()
            && value.trim().contains(char::is_whitespace)
            && !value.trim_start().starts_with(['/', '~', '.', '@', '-'])
            && !names_file(value);
        prose.then(|| match name {
            Some(name) => format!("{name}={PLACEHOLDER}"),
            None => PLACEHOLDER.to_owned(),
        })
    }

    fn is_empty(&self) -> bool {
        self.raw.is_empty()
    }
}

/// The words of `text[span]`, or `None` when the quoting cannot be read or a
/// substitution uses a form other than `$(...)`. `substitutions` are the
/// bodies of the ones the shell model found.
pub(super) fn read(
    text: &[char],
    span: (usize, usize),
    substitutions: &[(usize, usize)],
) -> Option<Vec<Word>> {
    let mut words = Vec::new();
    let mut word = Word::new();
    let mut quote = None;
    let mut at = span.0;
    while at < span.1 {
        let character = text[at];
        if quote != Some('\'') && character == '$' && text.get(at + 1) == Some(&'(') {
            // `$((` is arithmetic, which the model does not list.
            let (_, end) = *substitutions.iter().find(|(start, _)| *start == at + 2)?;
            if text.get(end) != Some(&')') || end >= span.1 {
                return None;
            }
            let body: String = text[at..=end].iter().collect();
            word.quoted_substitutions &= quote == Some('"');
            word.raw.push_str(&body);
            word.fixed.push_str(PLACEHOLDER);
            word.value.push_str(PLACEHOLDER);
            word.substitutions.push(text[at + 2..end].iter().collect());
            word.expands = true;
            at = end + 1;
            continue;
        }
        match (quote, character) {
            (Some(open), _) if character == open => {
                quote = None;
                word.push(character);
            }
            (Some('\''), _) => word.push_value(character),
            (_, '`') => return None,
            (_, '\\') => {
                let next = *text.get(at + 1).filter(|_| at + 1 < span.1)?;
                // The shell drops a line break written after a backslash.
                if next != '\n' {
                    word.quoted = true;
                    word.push(character);
                    // Double quotes keep the backslash before other characters.
                    if quote.is_some() && !matches!(next, '$' | '`' | '"' | '\\') {
                        word.value.push(character);
                    }
                    word.push_value(next);
                }
                at += 1;
            }
            (_, '$') => {
                word.expands = true;
                word.variable = true;
                word.push_value(character);
            }
            (Some(_), _) => word.push_value(character),
            (None, '\'' | '"') => {
                quote = Some(character);
                word.quoted = true;
                word.push(character);
            }
            // Process substitution, a subshell or a comment.
            (None, '(' | ')') => return None,
            (None, '#') if word.is_empty() => return None,
            (None, '<' | '>') => {
                let descriptor = word.raw.chars().all(|c| c.is_ascii_digit() || c == '&');
                if !word.redirect {
                    if !descriptor {
                        words.push(std::mem::replace(&mut word, Word::new()));
                    }
                    word.redirect = true;
                }
                word.push_value(character);
                // The target may follow after spaces.
                while text.get(at + 1).is_some_and(|c| matches!(c, ' ' | '\t')) && at + 1 < span.1 {
                    at += 1;
                }
            }
            (None, _) if character.is_whitespace() => {
                if !word.is_empty() {
                    words.push(std::mem::replace(&mut word, Word::new()));
                }
            }
            (None, _) => {
                // A file name pattern or a list in braces can become an option.
                word.expands |= matches!(character, '*' | '?' | '[' | '{');
                word.push_value(character);
            }
        }
        at += 1;
    }
    if quote.is_some() {
        return None;
    }
    if !word.is_empty() {
        words.push(word);
    }
    Some(words)
}

impl Word {
    fn new() -> Self {
        Self {
            quoted_substitutions: true,
            ..Self::default()
        }
    }

    fn push(&mut self, character: char) {
        self.raw.push(character);
        self.fixed.push(character);
    }

    fn push_value(&mut self, character: char) {
        self.push(character);
        self.value.push(character);
    }
}

#[cfg(test)]
mod tests {
    fn values(text: &str) -> Vec<String> {
        let text: Vec<char> = text.chars().collect();
        super::read(&text, (0, text.len()), &[])
            .unwrap()
            .into_iter()
            .map(|word| word.value)
            .collect()
    }

    #[test]
    fn a_backslash_reads_as_the_shell_reads_it() {
        assert_eq!(values(r#""\a b" \a\ b '\a'"#), ["\\a b", "a b", "\\a"]);
        assert_eq!(
            values(r#""--\title=x" --\title=x"#),
            ["--\\title=x", "--title=x"]
        );
        assert_eq!(values(r#""\$a \"b\" \\c""#), ["$a \"b\" \\c"]);
        assert_eq!(values("one \\\n two \"a\\\nb\""), ["one", "two", "ab"]);
    }
}
