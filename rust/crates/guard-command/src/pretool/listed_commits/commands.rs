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
