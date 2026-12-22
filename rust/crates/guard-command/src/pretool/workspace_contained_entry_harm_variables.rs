//! A path held in a variable is judged as the path it holds (D7). The
//! resolvers that admit commands elsewhere write the plain literals in; a
//! variable they leave in a path or a redirect target is unknown.

/// Commands whose arguments are only printed.
const PRINTS: &[&str] = &["echo", "printf"];
/// Commands whose arguments name no file whose content is read or changed.
/// A substitution in one is still read as its own command.
const NAMES_NO_FILE: &[&str] = &[
    "[", "[[", "declare", "export", "for", "local", "readonly", "test",
];
/// Words that may stand before the program of a command.
const KEYWORDS: &[&str] = &[
    "!", "{", "do", "elif", "else", "if", "then", "until", "while",
];

/// `text` with loops over literal words written out and each variable that
/// holds one plain literal replaced by it.
pub(super) fn expanded(text: &str, home: Option<&str>) -> String {
    let unrolled =
        crate::pretool::for_loop_unroll::unroll_at(text, home).unwrap_or_else(|| text.to_owned());
    let text = crate::pretool::generic::chain_literals::substitute(&unrolled).unwrap_or(unrolled);
    home_written_out(text, home)
}

/// `$HOME` written as the home folder, so the path is judged where it is.
fn home_written_out(text: String, home: Option<&str>) -> String {
    let plain = |home: &&str| {
        home.chars()
            .all(|c| c.is_ascii_alphanumeric() || "/._-".contains(c))
    };
    let Some(home) = home.filter(plain) else {
        return text;
    };
    if assigns(&text, "HOME") {
        return text;
    }
    let mut written = String::with_capacity(text.len());
    let mut rest = text.as_str();
    while let Some(at) = rest.find('$') {
        written.push_str(&rest[..at]);
        rest = &rest[at..];
        if let Some(after) = rest.strip_prefix("${HOME}") {
            written.push_str(home);
            rest = after;
        } else if let Some(after) = rest.strip_prefix("$HOME").filter(|after| {
            !after.starts_with(|next: char| next.is_ascii_alphanumeric() || next == '_')
        }) {
            written.push_str(home);
            rest = after;
        } else {
            written.push('$');
            rest = &rest[1..];
        }
    }
    written.push_str(rest);
    written
}

/// Whether `variable` is named other than to read it: assigned, exported or
/// filled by a builtin or a loop.
fn assigns(text: &str, variable: &str) -> bool {
    let identifier = |c: char| c.is_ascii_alphanumeric() || c == '_';
    text.match_indices(variable).any(|(at, name)| {
        let before = &text[..at];
        !before.ends_with('$')
            && !before.ends_with("${")
            && !before.ends_with(identifier)
            && !text[at + name.len()..].starts_with(identifier)
    })
}

/// Whether the command moves between folders, which changes `$PWD`.
fn changes_folder(text: &str) -> bool {
    text.split(|c: char| c.is_whitespace() || ";&|(){}`\"'".contains(c))
        .any(|word| matches!(word, "cd" | "pushd" | "popd"))
}

/// Whether a word that names a file still holds a variable. `$TMPDIR` is the
/// private folder the launcher sets and `$PWD` the call's folder, unless the
/// command assigns them or changes folder. With `printed`, what a substitution
/// prints is as unknown in a name as a variable.
pub(super) fn left_unknown(text: &str, printed: bool) -> bool {
    let assigns_tmpdir = assigns(text, "TMPDIR");
    let pwd_moves = assigns(text, "PWD") || changes_folder(text);
    let home_moves = assigns(text, "HOME");
    let (mut single, mut double, mut escaped) = (false, false, false);
    let mut command = Command::default();
    // The commands around the substitution or subshell being read.
    let mut outer: Vec<(Command, bool, char)> = Vec::new();
    let mut characters = text.chars().peekable();
    while let Some(current) = characters.next() {
        if escaped {
            escaped = false;
            command.word.push(current);
            continue;
        }
        if single {
            single = current != '\'';
            if single {
                command.word.push(current);
            }
            continue;
        }
        let closes = outer.last().is_some_and(|(_, _, close)| *close == current);
        // A substitution runs its own command, inside double quotes too.
        let opens = match current {
            '$' => characters.next_if_eq(&'(').map(|_| ')'),
            '`' if !closes => Some('`'),
            '(' if !double => Some(')'),
            _ => None,
        };
        if let Some(close) = opens {
            outer.push((std::mem::take(&mut command), double, close));
            double = false;
            continue;
        }
        if closes && (!double || current == '`') {
            if command.end_word() {
                crate::pretool::screen_trace::step("wc_entry_harm_variables:120");
                return true;
            }
            let held = command.held_variable;
            if let Some((around, quoted, _)) = outer.pop() {
                command = around;
                double = quoted;
                // What it printed is as unknown as what it was given.
                command.variable |= held || printed;
                command.held_variable |= held;
                command.word.push('_');
            }
            continue;
        }
        match current {
            '\\' => escaped = true,
            '\'' if !double => single = true,
            '"' => double = !double,
            '~' if home_moves && command.word.is_empty() => {
                command.variable = true;
                command.held_variable = true;
                command.word.push(current);
            }
            '$' => {
                let mut rest = characters.clone();
                if rest.peek() == Some(&'{') {
                    rest.next();
                    while rest.next_if(|next| matches!(next, '#' | '!')).is_some() {}
                }
                let name: String = std::iter::from_fn(|| {
                    rest.next_if(|next| next.is_ascii_alphanumeric() || *next == '_')
                })
                .collect();
                // A positional holds what the command does not show.
                let named = !name.is_empty() || matches!(rest.peek(), Some('@' | '*'));
                // An ANSI-C string may spell a path with escapes.
                if !double && characters.peek() == Some(&'\'') && spells_by_code(&characters) {
                    command.variable = true;
                    command.held_variable = true;
                }
                let launcher_set =
                    (name == "TMPDIR" && !assigns_tmpdir) || (name == "PWD" && !pwd_moves);
                if named && !launcher_set {
                    command.variable = true;
                    command.held_variable = true;
                }
                command.word.push(current);
            }
            ' ' | '\t' if !double => {
                if command.end_word() {
                    crate::pretool::screen_trace::step("wc_entry_harm_variables:169");
                    return true;
                }
            }
            '<' | '>' if !double => {
                if command.end_word() {
                    crate::pretool::screen_trace::step("wc_entry_harm_variables:174");
                    return true;
                }
                // `>&2` and `>|` belong to the operator.
                while characters
                    .next_if(|next| matches!(next, '<' | '>' | '&' | '|'))
                    .is_some()
                {}
                command.target = true;
            }
            ';' | '&' | '|' | ')' | '\n' if !double => {
                if command.end_word() {
                    crate::pretool::screen_trace::step("wc_entry_harm_variables:185");
                    return true;
                }
                command = Command {
                    held_variable: command.held_variable,
                    ..Command::default()
                };
            }
            _ => command.word.push(current),
        }
    }
    command.end_word()
        || crate::pretool::screen_trace::step("wc_entry_harm_variables:196") || outer
            .into_iter()
            .any(|(mut around, _, _)| around.end_word())
}

/// Whether the string opening at `rest` writes characters by their codes.
fn spells_by_code(rest: &std::iter::Peekable<std::str::Chars<'_>>) -> bool {
    let body: String = rest.clone().skip(1).take_while(|c| *c != '\'').collect();
    body.split('\\')
        .skip(1)
        .any(|code| code.starts_with(|c: char| c.is_ascii_digit() || "xuUc".contains(c)))
}

/// The simple command being read.
#[derive(Default)]
struct Command {
    program: Option<String>,
    word: String,
    variable: bool,
    target: bool,
    /// Whether any word since the substitution opened held a variable.
    held_variable: bool,
}

impl Command {
    /// Closes the current word: `true` when it names a file through a
    /// variable.
    fn end_word(&mut self) -> bool {
        let word = std::mem::take(&mut self.word);
        let variable = std::mem::take(&mut self.variable);
        if word.is_empty() {
            return false;
        }
        if std::mem::take(&mut self.target) {
            return variable;
        }
        match &self.program {
            Some(program) => variable && !PRINTS.contains(&program.as_str()),
            None => {
                let assignment = word.split_once('=').is_some_and(|(name, _)| {
                    !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                });
                if assignment || KEYWORDS.contains(&word.as_str()) {
                    return false;
                }
                let names_no_file = NAMES_NO_FILE.contains(&word.as_str());
                self.program = Some(if names_no_file {
                    "echo".to_owned()
                } else {
                    word
                });
                variable
            }
        }
    }
}

/// `program < file` written as `cat file | program`, which reads the same and
/// is a form the parser splits. The pipe form is judged like any other, so a
/// program fed names or code this way is held as it is behind a pipe. A
/// heredoc, a compound command, a command already on the far side of a pipe
/// and a target that is not one plain word are left alone.
pub(in crate::pretool) fn piped_inputs(text: &str) -> Option<String> {
    if text.contains("<<") {
        crate::pretool::screen_trace::step("wc_entry_harm_variables:260");
        return None;
    }
    let characters: Vec<char> = text.chars().collect();
    let (mut single, mut double, mut at) = (false, false, 0);
    let (mut out, mut current, mut inputs) = (String::new(), String::new(), Vec::new());
    let (mut after_pipe, mut changed) = (false, false);
    while let Some(&character) = characters.get(at) {
        let quoted = single || double;
        match character {
            '\\' if !single => {
                current.push(character);
                if let Some(&next) = characters.get(at + 1) {
                    current.push(next);
                }
                at += 2;
                continue;
            }
            '\'' if !double => single = !single,
            '"' if !single => double = !double,
            '<' if !quoted => {
                // A number names the descriptor, which a pipe does not.
                if after_pipe
                    || crate::pretool::screen_trace::step("wc_entry_harm_variables:282") || current.ends_with(|c: char| c.is_ascii_digit())
                    || crate::pretool::screen_trace::step("wc_entry_harm_variables:283") || matches!(characters.get(at + 1), Some('(' | '&' | '>'))
                {
                    crate::pretool::screen_trace::step("wc_entry_harm_variables:285");
                    return None;
                }
                at += 1;
                while characters.get(at) == Some(&' ') {
                    at += 1;
                }
                let target: String = characters[at..]
                    .iter()
                    .take_while(|c| c.is_ascii_alphanumeric() || "._-/~".contains(**c))
                    .collect();
                at += target.len();
                let ends = characters.get(at);
                if target.is_empty() || ends.is_some_and(|c| !" ;|&>\n".contains(*c)) {
                    crate::pretool::screen_trace::step("wc_entry_harm_variables:298");
                    return None;
                }
                inputs.push(target);
                changed = true;
                continue;
            }
            ';' | '\n' | '|' | '&' if !quoted => {
                // `>&`, `<&` and `&>` belong to a redirect.
                if character == '&'
                    && (current.ends_with('>') || characters.get(at + 1) == Some(&'>'))
                {
                    current.push(character);
                    at += 1;
                    continue;
                }
                out.push_str(&fed(&current, &inputs)?);
                current.clear();
                inputs.clear();
                out.push(character);
                let doubled =
                    matches!(character, '|' | '&') && characters.get(at + 1) == Some(&character);
                if doubled {
                    out.push(character);
                    at += 1;
                }
                after_pipe = character == '|' && !doubled;
                at += 1;
                continue;
            }
            _ => {}
        }
        current.push(character);
        at += 1;
    }
    out.push_str(&fed(&current, &inputs)?);
    changed.then_some(out)
}

/// `segment` with its one input file piped in front of it.
fn fed(segment: &str, inputs: &[String]) -> Option<String> {
    const COMPOUND: [&str; 9] = ["do", "done", "fi", "esac", "}", ")", "while", "for", "if"];
    match inputs {
        [] => Some(segment.to_owned()),
        [input] => {
            let command = segment.trim_start();
            let first = command.split_whitespace().next().unwrap_or_default();
            if first.is_empty() || first.starts_with(['(', '{', ')']) || COMPOUND.contains(&first) {
                crate::pretool::screen_trace::step("wc_entry_harm_variables:345");
                return None;
            }
            let lead = &segment[..segment.len() - command.len()];
            Some(format!("{lead}cat {input} | {command}"))
        }
        _ => None,
    }
}
