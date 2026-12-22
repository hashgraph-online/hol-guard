//! Plain `< path` input redirects.
//!
//! `cmd < file` reads `file` and hands its bytes to `cmd` on standard input,
//! which is what `cat file | cmd` does. The projection models it that way,
//! in the place of the command that carries the redirect, so the read keeps
//! the proof `cat` gets and `cmd` stays an operand-free filter.

use super::trailing_word;

/// Where the command a later input redirect belongs to starts in the
/// projected text.
///
/// While every separator so far is `;`, `&&`, `||` or a newline, each
/// command runs on its own after the one before it, so the redirect belongs
/// to the command since the last separator. A background `&`, a group or a
/// substitution makes that placement unclear, and the redirect keeps the
/// fail-closed path.
///
/// A plain pipe makes it unclear only until the pipeline ends. `;`, `&&` or
/// `||` after it starts a command of its own, so `ls | wc -l; wc -l < log`
/// places the redirect on the last command. A newline does not end it,
/// because `ls |` followed by a newline continues the same pipeline.
pub(super) struct InputSite {
    list_only: bool,
    piped: bool,
    /// Whether any command before this one wrote into a pipe.
    pipe_seen: bool,
    segment_start: usize,
}

impl InputSite {
    pub(super) fn new() -> Self {
        Self {
            list_only: true,
            piped: false,
            pipe_seen: false,
            segment_start: 0,
        }
    }

    /// Note the separator at `index`, before it is pushed onto `out`.
    pub(super) fn separator(&mut self, chars: &[char], index: usize, out: &str) {
        if list_separator(chars, index) {
            if chars[index] != '\n' {
                self.piped = false;
            }
            self.segment_start = out.len() + chars[index].len_utf8();
        } else if plain_pipe(chars, index) {
            self.piped = true;
            self.pipe_seen = true;
        } else {
            self.list_only = false;
            self.pipe_seen |= chars[index] == '|';
        }
    }

    /// Note text whose placement this does not follow, such as a
    /// substitution inside quotes.
    pub(super) fn opaque(&mut self) {
        self.list_only = false;
    }

    /// The offset a redirect seen now belongs at, or `None` when it cannot
    /// be placed. Literal standard input already fed to an earlier command
    /// leaves which command reads what unclear, so it is refused too.
    fn start(&self, separated: bool, saw_stdin_data: bool) -> Option<usize> {
        if !separated {
            Some(0)
        } else {
            (self.list_only && !self.piped && !saw_stdin_data).then_some(self.segment_start)
        }
    }
}

/// Words that open or continue a compound command, whose body shares the
/// standard input of the whole.
const COMPOUND_WORDS: &[&str] = &[
    "while", "until", "for", "select", "if", "then", "elif", "else", "do", "case",
];

impl InputSite {
    /// Whether no pipe feeds the command a redirect seen now belongs to.
    ///
    /// Taking standard input away from a command a pipe feeds changes what it
    /// reads: `ls | rg word` filters the listing, and `ls | rg word
    /// </dev/null` searches the folder. A loop or group after a pipe passes
    /// the pipe on to each command in it, so after any pipe only a plain list
    /// is followed.
    fn unpiped(&self, out: &str) -> bool {
        !self.pipe_seen
            || (self.list_only
                && !self.piped
                && !out
                    // Split on any operator too: `ls|while`, `true&&until`.
                    .split(|value: char| !value.is_ascii_alphanumeric())
                    .any(|word| COMPOUND_WORDS.contains(&word)))
    }
}

/// The index after `< /dev/null` at `start`, which hands the command an empty
/// standard input: no file is read, so the command is the one left without
/// it. `None` for any other redirect, and for a command a pipe feeds.
///
/// A word glued to the operator is the command's own operand
/// (`cat notes.md</dev/null`) unless it is a descriptor, by number or as
/// `{name}`; only `0`, standard input itself, is dropped with the redirect.
fn remove_null(chars: &[char], start: usize, out: &mut String, site: &InputSite) -> Option<usize> {
    let mut index = start + 1;
    while matches!(chars.get(index), Some(' ' | '\t')) {
        index += 1;
    }
    let length = chars[index..]
        .iter()
        .take_while(|value| !value.is_whitespace() && !matches!(value, ';' | '|' | '&' | ')'))
        .count();
    let target: String = chars[index..index + length].iter().collect();
    let number = descriptor(out);
    // A later here-document or here-string feeds the command after all, and
    // a line continuation can join a descriptor to the redirect.
    if later_heredoc(&chars[index + length..])
        || chars.windows(2).any(|pair| pair == ['\\', '\n'])
        || !matches!(
            target.as_str(),
            "/dev/null" | "'/dev/null'" | "\"/dev/null\""
        )
        || number.is_some_and(|number| number != "0")
        || trailing_word(out).ends_with('}')
        || !site.unpiped(out)
    {
        return None;
    }
    if number.is_some() {
        out.pop();
    }
    Some(index + length)
}

/// The descriptor number written right before a redirect: the digits that
/// end `out` when they make a whole shell word, after nothing, unescaped
/// blank space or an operator (`(0<`, `&&0<`). Digits that end a longer word,
/// `notes\ 0<`, are part of the command's operand.
fn descriptor(out: &str) -> Option<&str> {
    let start = out
        .trim_end_matches(|value: char| value.is_ascii_digit())
        .len();
    let before: Vec<char> = out[..start].chars().collect();
    let separated = before.last().is_none_or(|value| {
        (value.is_whitespace() || matches!(value, ';' | '|' | '&' | '(' | '`'))
            && !escaped(&before, before.len() - 1)
    });
    (start < out.len() && separated).then_some(&out[start..])
}

/// Whether `<<` appears in `rest` outside quotes.
fn later_heredoc(rest: &[char]) -> bool {
    let (mut single, mut double) = (false, false);
    rest.iter().enumerate().any(|(at, value)| {
        match value {
            '\'' if !double && (single || !escaped(rest, at)) => single = !single,
            '"' if !single && !escaped(rest, at) => double = !double,
            _ => {}
        }
        !single && !double && *value == '<' && rest.get(at + 1) == Some(&'<')
    })
}

/// `;`, a newline, or either half of `&&` or `||`.
fn list_separator(chars: &[char], index: usize) -> bool {
    let current = chars[index];
    let previous = index.checked_sub(1).and_then(|at| chars.get(at));
    let next = chars.get(index + 1);
    match current {
        // `;;` and `;&` end a `case` arm.
        ';' => previous != Some(&';') && !matches!(next, Some(';' | '&')),
        '\n' => true,
        // An escaped twin is a literal character, so `\||` is a word and a
        // pipe, not `||`.
        '&' | '|' => {
            (previous == Some(&current) && !escaped(chars, index - 1)) || next == Some(&current)
        }
        _ => false,
    }
}

/// A lone `|` joining two commands of one pipeline. `|&` also pipes standard
/// error and an escaped `\|` before it is a literal, so both stay unclear.
fn plain_pipe(chars: &[char], index: usize) -> bool {
    let previous = index.checked_sub(1).and_then(|at| chars.get(at));
    chars[index] == '|'
        && !matches!(chars.get(index + 1), Some('|' | '&'))
        && previous != Some(&'|')
}

/// Whether an odd run of backslashes right before `index` escapes it.
fn escaped(chars: &[char], index: usize) -> bool {
    chars[..index]
        .iter()
        .rev()
        .take_while(|character| **character == '\\')
        .count()
        % 2
        == 1
}

/// Remove a plain `< path` input redirect, recording the file it reads and
/// where the command it feeds starts.
///
/// `<<`, `<<<`, `<&` and `<>` are other forms and keep the fail-closed path,
/// as does a second redirect on the same command, a target the shell would
/// expand, or a redirect [`InputSite`] cannot place. Each command of a list
/// may carry its own, so `wc -l < a; wc -l < b` reads both files. `0<` names
/// standard input by number and is the same redirect; any other word glued to
/// the operator is a descriptor or text this scan does not read.
pub(super) fn remove(
    chars: &[char],
    start: usize,
    out: &mut String,
    site: (&InputSite, bool, bool),
    input_sources: &mut Vec<(String, usize)>,
) -> Option<usize> {
    let (site, separated, saw_stdin_data) = site;
    if !saw_stdin_data {
        if let Some(end) = remove_null(chars, start, out, site) {
            return Some(end);
        }
    }
    let at = site.start(separated, saw_stdin_data)?;
    let descriptor = trailing_word(out);
    if input_sources.last().is_some_and(|(_, last)| *last >= at)
        || matches!(chars.get(start + 1), Some('&' | '>'))
        || !matches!(descriptor, "" | "0")
    {
        return None;
    }
    if descriptor == "0" {
        out.pop();
    }
    let mut index = start + 1;
    while matches!(chars.get(index), Some(' ' | '\t')) {
        index += 1;
    }
    let target_start = index;
    if let Some(quote) = chars.get(index).filter(|value| matches!(value, '"' | '\'')) {
        index += 1;
        while chars.get(index).is_some_and(|value| value != quote) {
            index += 1;
        }
        index += 1;
        if index > chars.len() {
            return None;
        }
    }
    while chars
        .get(index)
        .is_some_and(|value| !value.is_whitespace() && !matches!(value, ';' | '|' | '&' | ')'))
    {
        index += 1;
    }
    let target: String = chars[target_start..index].iter().collect();
    if !super::super::substituted_input::literal_target(&target) {
        return None;
    }
    // The guard above leaves `out` empty or ended by its own separator, so
    // the removed redirect needs none of its own.
    input_sources.push((target, at));
    Some(index)
}

/// `command` with the reader of each source spliced in front of the command
/// that starts at its offset in `out`.
///
/// A lone first command keeps its trimmed text, where an empty command
/// already stands for the no-op. Any other command has to be there, or the
/// splice would leave a dangling pipe. Sources are spliced from the last one
/// back, so each earlier offset still points where it did.
pub(super) fn splice(out: &str, command: String, sources: &[(String, usize)]) -> Option<String> {
    match sources {
        [] => return Some(command),
        [(source, 0)] => return Some(format!("cat {source} | {command}")),
        _ => {}
    }
    let mut text = out.to_owned();
    for (source, at) in sources.iter().rev() {
        let before = text.get(..*at)?;
        let rest = text.get(*at..)?.trim_start();
        if rest.is_empty() || rest.starts_with([';', '&', '|']) {
            return None;
        }
        text = format!("{before} cat {source} | {rest}");
    }
    Some(text.trim().to_owned())
}

#[cfg(test)]
mod tests {
    use super::descriptor;

    #[test]
    fn a_descriptor_is_a_whole_word_of_digits() {
        for (out, number) in [
            ("cat README.md 0", Some("0")),
            ("0", Some("0")),
            ("(0", Some("0")),
            ("true&&0", Some("0")),
            ("true;0", Some("0")),
            ("cat README.md 3", Some("3")),
            ("cat notes\\ 0", None),
            ("cat notes0", None),
            ("cat README.md", None),
            ("cat ", None),
        ] {
            assert_eq!(descriptor(out), number, "{out}");
        }
    }
}
