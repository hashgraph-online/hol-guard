//! A path held in a variable is judged as the path it holds (D7). The
//! resolvers that admit commands elsewhere write the plain literals in; a
//! variable they leave in a path or a redirect target is unknown.

/// Commands whose arguments are only printed.
const PRINTS: &[&str] = &["echo", "printf"];
/// Commands whose arguments name no file whose content is read or changed.
/// A substitution in one is still read as its own command.
const NAMES_NO_FILE: &[&str] = &["[", "[[", "declare", "export", "local", "readonly", "test"];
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
    if assigns_home(&text) {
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

/// Whether `HOME` is named other than to read it: assigned, exported or filled
/// by a builtin.
fn assigns_home(text: &str) -> bool {
    let identifier = |c: char| c.is_ascii_alphanumeric() || c == '_';
    text.match_indices("HOME").any(|(at, name)| {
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
/// command assigns them or changes folder.
pub(super) fn left_unknown(text: &str) -> bool {
    let assigns_tmpdir = text.contains("TMPDIR=");
    let pwd_moves = text.contains("PWD=") || changes_folder(text);
    let home_moves = assigns_home(text);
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
                return true;
            }
            let held = command.held_variable;
            if let Some((around, quoted, _)) = outer.pop() {
                command = around;
                double = quoted;
                // What it printed is as unknown as what it was given.
                command.variable |= held;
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
                let named = name.starts_with(|first: char| !first.is_ascii_digit());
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
                    return true;
                }
            }
            '<' | '>' if !double => {
                if command.end_word() {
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
        || outer
            .into_iter()
            .any(|(mut around, _, _)| around.end_word())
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
