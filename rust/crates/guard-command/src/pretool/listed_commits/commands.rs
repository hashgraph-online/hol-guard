//! The simple commands of a shell list, with the words of each as written.

/// What a word keeps of a substitution it holds.
pub(super) const SUBSTITUTION: &str = "$()";

/// One simple command: its words, quotes kept, and the files it redirects to
/// or from. A substitution inside a word is a command of its own and leaves
/// nothing in the word but [`SUBSTITUTION`].
#[derive(Default)]
pub(super) struct Command {
    pub(super) words: Vec<String>,
    pub(super) targets: Vec<String>,
    /// Whether a substitution or a subshell runs it.
    pub(super) nested: bool,
}

impl Command {
    /// The variable the command's first word assigns.
    pub(super) fn assigned(&self) -> Option<&str> {
        let (name, _) = self.words.first()?.split_once('=')?;
        (!name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
            .then_some(name)
    }

    pub(super) fn all_words(&self) -> impl Iterator<Item = &String> {
        self.words.iter().chain(&self.targets)
    }
}

#[derive(Default)]
struct Frame {
    command: Command,
    word: Option<String>,
    redirected: bool,
    double: bool,
}

impl Frame {
    fn push(&mut self, text: &str) {
        self.word.get_or_insert_with(String::new).push_str(text);
    }

    fn end_word(&mut self) {
        if let Some(word) = self.word.take() {
            if std::mem::take(&mut self.redirected) {
                self.command.targets.push(word);
            } else {
                self.command.words.push(word);
            }
        }
    }

    fn end_command(&mut self, nested: bool, done: &mut Vec<Command>) {
        self.end_word();
        let mut command = std::mem::take(&mut self.command);
        command.nested = nested;
        if !command.words.is_empty() || !command.targets.is_empty() {
            done.push(command);
        }
    }
}

/// The commands of `text`, one inside a substitution before the command that
/// holds it, or `None` when it holds
/// text this does not split.
pub(super) fn read(text: &str) -> Option<Vec<Command>> {
    let mut done = Vec::new();
    let mut outer: Vec<Frame> = Vec::new();
    let mut frame = Frame::default();
    let mut characters = text.chars().peekable();
    while let Some(c) = characters.next() {
        match c {
            '\\' if frame.double => {
                let escaped = characters.next()?;
                // `\$name` prints the name; the screen reads it as a use.
                frame.push(&format!("\\{escaped}"));
            }
            '"' => {
                frame.double = !frame.double;
                frame.push("\"");
            }
            '$' if characters.next_if_eq(&'(').is_some() => {
                if characters.peek() == Some(&'(') {
                    return None;
                }
                frame.push(SUBSTITUTION);
                outer.push(std::mem::take(&mut frame));
            }
            '$' if characters.peek() == Some(&'{') => {
                let mut name = String::from("$");
                loop {
                    let next = characters.next()?;
                    if matches!(next, '$' | '\'' | '"' | '\\' | '`') {
                        return None;
                    }
                    name.push(next);
                    if next == '}' {
                        break;
                    }
                }
                frame.push(&name);
            }
            _ if frame.double => frame.push(c.encode_utf8(&mut [0; 4])),
            // Nothing expands inside single quotes, so the text leaves no
            // use of a name behind.
            '\'' => loop {
                match characters.next()? {
                    '\'' => {
                        frame.push("''");
                        break;
                    }
                    '$' => frame.push("_"),
                    inner => frame.push(inner.encode_utf8(&mut [0; 4])),
                }
            },
            // A comment: its quotes are plain text to the shell, and reading
            // them here would hide the commands after it.
            '#' if frame.word.is_none() => return None,
            '\\' | '`' => return None,
            ' ' | '\t' => frame.end_word(),
            '>' | '<' => {
                if frame.redirected && frame.word.is_none() {
                    return None;
                }
                frame.end_word();
                frame.redirected = true;
                characters.next_if(|next| matches!(next, '>' | '&' | '|'));
            }
            '&' if characters.next_if_eq(&'>').is_some() => {
                frame.end_word();
                frame.redirected = true;
                characters.next_if_eq(&'>');
            }
            ';' | '&' | '|' | '\n' => frame.end_command(!outer.is_empty(), &mut done),
            // `((n++))` is arithmetic that can set a variable.
            '(' if characters.peek() == Some(&'(') => return None,
            '(' => outer.push(std::mem::take(&mut frame)),
            ')' => {
                frame.end_command(!outer.is_empty(), &mut done);
                frame = outer.pop()?;
            }
            _ => frame.push(c.encode_utf8(&mut [0; 4])),
        }
    }
    if frame.double || !outer.is_empty() {
        return None;
    }
    frame.end_command(!outer.is_empty(), &mut done);
    Some(done)
}

/// The text after the whole word `word`, outside quotes.
pub(super) fn text_after_word<'a>(text: &'a str, word: &str) -> Option<&'a str> {
    let mut quote = None;
    let mut boundary = true;
    let mut characters = text.char_indices().peekable();
    while let Some((at, character)) = characters.next() {
        if let Some(open) = quote {
            if character == open {
                quote = None;
            }
            boundary = false;
            continue;
        }
        match character {
            '\'' | '"' => {
                quote = Some(character);
                boundary = false;
            }
            '\\' => {
                characters.next();
                boundary = false;
            }
            character
                if character.is_whitespace() || matches!(character, ';' | '|' | '&' | '\n') =>
            {
                boundary = true;
            }
            _ if boundary && text[at..].starts_with(word) => {
                let after = &text[at + word.len()..];
                let ends = after.chars().next().is_none_or(|next| {
                    next.is_whitespace() || matches!(next, ';' | '|' | '&' | '\n' | '<' | '>')
                });
                if ends {
                    return Some(after);
                }
                boundary = false;
            }
            _ => boundary = false,
        }
    }
    None
}

/// `text` up to the next unquoted command separator.
pub(super) fn until_separator(text: &str) -> &str {
    let mut quote = None;
    for (at, character) in text.char_indices() {
        if let Some(open) = quote {
            if character == open {
                quote = None;
            }
            continue;
        }
        match character {
            '\'' | '"' => quote = Some(character),
            ';' | '|' | '&' | '\n' => return &text[..at],
            _ => {}
        }
    }
    text
}

/// Whether `body`'s `done` leaves the pipe as the loop's input.
pub(super) fn keeps_pipe(body: &str) -> bool {
    text_after_word(body, "done").is_some_and(|after| !replaces_stdin(until_separator(after)))
}

/// `printf -v`, including `-v` hidden in quotes such as `-""v`.
pub(super) fn writes_a_variable(program: &str, arguments: &[&str]) -> bool {
    program == "printf"
        && arguments
            .iter()
            .any(|word| word.replace(['"', '\''], "").contains("-v"))
}

/// Arithmetic that stores a new value on each pass: `n++`, or an assignment
/// inside `[[ ]]` or `$[ ]`.
pub(super) fn mutates(word: &str) -> bool {
    let bare = word.replace(['"', '\''], "");
    if bare.contains("++") {
        return true;
    }
    let arithmetic = bare.contains("$[") || bare.contains("[[") || bare.contains("]]");
    arithmetic && (bare.contains("--") || bare.contains('='))
}

/// Whether an unquoted `<` redirects standard input. A numbered descriptor
/// other than `0` does not: `2<file` leaves the pipe in place.
pub(super) fn replaces_stdin(text: &str) -> bool {
    let mut quote = None;
    let mut descriptor = String::new();
    let mut fresh = true;
    let mut characters = text.chars().peekable();
    while let Some(character) = characters.next() {
        if let Some(open) = quote {
            if character == open {
                quote = None;
            }
            continue;
        }
        match character {
            '\'' | '"' => {
                quote = Some(character);
                descriptor.clear();
                fresh = false;
            }
            '\\' => {
                characters.next();
                descriptor.clear();
                fresh = false;
            }
            ' ' | '\t' | '\n' | ';' | '|' | '&' => {
                descriptor.clear();
                fresh = true;
            }
            '<' => {
                if descriptor.is_empty() || descriptor == "0" {
                    return true;
                }
                descriptor.clear();
                fresh = false;
            }
            character if character.is_ascii_digit() && (fresh || !descriptor.is_empty()) => {
                descriptor.push(character);
                fresh = false;
            }
            _ => {
                descriptor.clear();
                fresh = false;
            }
        }
    }
    false
}
