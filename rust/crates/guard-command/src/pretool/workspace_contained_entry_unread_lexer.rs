//! The words of a command the parser did not read, for the screen beside it.
//! Nothing here is expanded: a part only the shell could know is marked
//! [`HIDDEN`].

/// Stands in a word for text only the shell can know.
pub(super) const HIDDEN: char = '\u{1}';
/// How deep substitutions and scripts may nest.
pub(super) const MAX_DEPTH: u8 = 8;

/// One simple command of the text.
#[derive(Default)]
pub(super) struct Command {
    pub(super) words: Vec<String>,
    /// Each heredoc it reads: the body, and whether the delimiter was quoted.
    pub(super) heredocs: Vec<(String, bool)>,
    /// The word of a `<<<`.
    pub(super) here_string: Option<String>,
    /// Commands joined by pipes share a number.
    pub(super) pipeline: usize,
    pub(super) piped_in: bool,
}

/// The commands of `text`, with those inside substitutions listed too.
/// `None` when the text does not close what it opens.
pub(super) fn commands(text: &str, depth: u8) -> Option<Vec<Command>> {
    if depth > MAX_DEPTH {
        return None;
    }
    let chars: Vec<char> = text.chars().collect();
    let mut lexer = Lexer {
        chars: &chars,
        at: 0,
        depth,
        done: Vec::new(),
        current: Command::default(),
        word: None,
        redirect: Redirect::None,
        pending: Vec::new(),
        nested: Vec::new(),
    };
    lexer.run(false)?;
    let mut all = lexer.done;
    // Numbered past the outer pipelines, so none are read as one.
    let base = all.iter().map(|c| c.pipeline + 1).max().unwrap_or(0);
    for command in lexer.nested {
        all.push(Command {
            pipeline: base + command.pipeline,
            ..command
        });
    }
    Some(all)
}

/// The commands of the substitutions in a heredoc body the shell expands.
pub(super) fn substitutions(body: &str, depth: u8) -> Option<Vec<Command>> {
    let chars: Vec<char> = body.chars().collect();
    let mut lexer = Lexer {
        chars: &chars,
        at: 0,
        depth,
        done: Vec::new(),
        current: Command::default(),
        word: None,
        redirect: Redirect::None,
        pending: Vec::new(),
        nested: Vec::new(),
    };
    while let Some(next) = lexer.peek(0) {
        match next {
            '\\' => lexer.at += 2,
            '$' => lexer.dollar()?,
            '`' => lexer.backtick()?,
            _ => lexer.at += 1,
        }
    }
    Some(lexer.nested)
}

#[derive(Clone, Copy)]
enum Redirect {
    None,
    /// The next word names a file, not an argument.
    File,
    HereString,
    Heredoc {
        strip_tabs: bool,
    },
}

/// A heredoc whose body starts after the next line break.
struct Pending {
    delimiter: String,
    quoted: bool,
    strip_tabs: bool,
    command: usize,
}

struct Lexer<'a> {
    chars: &'a [char],
    at: usize,
    depth: u8,
    done: Vec<Command>,
    current: Command,
    /// The word being read, and whether any of it was quoted.
    word: Option<(String, bool)>,
    redirect: Redirect,
    pending: Vec<Pending>,
    nested: Vec<Command>,
}

impl Lexer<'_> {
    fn peek(&self, ahead: usize) -> Option<char> {
        self.chars.get(self.at + ahead).copied()
    }

    fn push(&mut self, character: char) {
        self.word
            .get_or_insert_with(Default::default)
            .0
            .push(character);
    }

    fn quoted(&mut self) {
        self.word.get_or_insert_with(Default::default).1 = true;
    }

    fn end_word(&mut self) {
        let Some((word, quoted)) = self.word.take() else {
            return;
        };
        match std::mem::replace(&mut self.redirect, Redirect::None) {
            Redirect::None => self.current.words.push(word),
            Redirect::File => {}
            Redirect::HereString => self.current.here_string = Some(word),
            Redirect::Heredoc { strip_tabs } => self.pending.push(Pending {
                delimiter: word,
                quoted,
                strip_tabs,
                command: self.done.len(),
            }),
        }
    }

    fn end_command(&mut self, piped: bool) {
        self.end_word();
        let pipeline = self.current.pipeline;
        let next = Command {
            pipeline: if piped { pipeline } else { pipeline + 1 },
            piped_in: piped,
            ..Command::default()
        };
        self.done.push(std::mem::replace(&mut self.current, next));
    }

    /// Read to the end of the text, or with `closing` to the `)` that ends a
    /// substitution.
    fn run(&mut self, closing: bool) -> Option<()> {
        let mut open = 0usize;
        while let Some(next) = self.peek(0) {
            match next {
                ' ' | '\t' | '\r' => {
                    self.end_word();
                    self.at += 1;
                }
                '\n' => {
                    self.end_command(false);
                    self.at += 1;
                    self.bodies()?;
                }
                '#' if self.word.is_none() => {
                    while self.peek(0).is_some_and(|c| c != '\n') {
                        self.at += 1;
                    }
                }
                '\\' => {
                    match self.peek(1) {
                        Some('\n') => {}
                        Some(escaped) => {
                            self.quoted();
                            self.push(escaped);
                        }
                        None => return None,
                    }
                    self.at += 2;
                }
                '\'' => self.single()?,
                '"' => self.double()?,
                '$' => self.dollar()?,
                '`' => self.backtick()?,
                '<' | '>' if self.peek(1) == Some('(') => {
                    self.at += 1;
                    self.parenthesized()?;
                }
                '<' | '>' => self.redirection(next),
                '&' if self.peek(1) == Some('>') => {
                    self.end_word();
                    self.at += 1;
                }
                '|' => {
                    let or = self.peek(1) == Some('|');
                    self.end_command(!or);
                    self.at += 1 + usize::from(or || self.peek(1) == Some('&'));
                }
                ';' | '&' => {
                    self.end_command(false);
                    self.at += 1;
                }
                '(' => {
                    open += 1;
                    self.end_command(false);
                    self.at += 1;
                }
                ')' => {
                    self.end_command(false);
                    self.at += 1;
                    if closing && open == 0 {
                        return Some(());
                    }
                    open = open.saturating_sub(1);
                }
                other => {
                    self.push(other);
                    self.at += 1;
                }
            }
        }
        if closing {
            return None;
        }
        self.end_command(false);
        // A body that never ends was still handed to its command.
        self.bodies()
    }

    fn redirection(&mut self, first: char) {
        // `2>` names a descriptor, not an argument.
        if self
            .word
            .as_ref()
            .is_some_and(|(word, _)| word.bytes().all(|b| b.is_ascii_digit()))
        {
            self.word = None;
        }
        self.end_word();
        if first == '<' && self.peek(1) == Some('<') {
            if self.peek(2) == Some('<') {
                self.redirect = Redirect::HereString;
                self.at += 3;
            } else {
                let strip_tabs = self.peek(2) == Some('-');
                self.redirect = Redirect::Heredoc { strip_tabs };
                self.at += 2 + usize::from(strip_tabs);
            }
            return;
        }
        self.redirect = Redirect::File;
        self.at += 1;
        if matches!(self.peek(0), Some('>' | '&' | '|')) {
            self.at += 1;
        }
    }

    fn bodies(&mut self) -> Option<()> {
        for pending in std::mem::take(&mut self.pending) {
            let mut body = String::new();
            while self.at < self.chars.len() {
                let end = self.chars[self.at..]
                    .iter()
                    .position(|c| *c == '\n')
                    .map_or(self.chars.len(), |found| self.at + found);
                let mut line: String = self.chars[self.at..end].iter().collect();
                self.at = (end + 1).min(self.chars.len());
                if pending.strip_tabs {
                    line = line.trim_start_matches('\t').to_owned();
                }
                if line == pending.delimiter {
                    break;
                }
                body.push_str(&line);
                body.push('\n');
            }
            self.done
                .get_mut(pending.command)?
                .heredocs
                .push((body, pending.quoted));
        }
        Some(())
    }

    fn single(&mut self) -> Option<()> {
        self.quoted();
        self.at += 1;
        loop {
            let next = self.peek(0)?;
            self.at += 1;
            if next == '\'' {
                return Some(());
            }
            self.push(next);
        }
    }

    fn double(&mut self) -> Option<()> {
        self.quoted();
        self.at += 1;
        loop {
            match self.peek(0)? {
                '"' => {
                    self.at += 1;
                    return Some(());
                }
                '\\' => {
                    let escaped = self.peek(1)?;
                    if !matches!(escaped, '$' | '`' | '"' | '\\' | '\n') {
                        self.push('\\');
                    }
                    if escaped != '\n' {
                        self.push(escaped);
                    }
                    self.at += 2;
                }
                '$' => self.dollar()?,
                '`' => self.backtick()?,
                other => {
                    self.push(other);
                    self.at += 1;
                }
            }
        }
    }

    fn dollar(&mut self) -> Option<()> {
        match self.peek(1) {
            Some('(') if self.peek(2) == Some('(') => {
                // Arithmetic spells a number; only a substitution inside runs.
                self.at += 1;
                let body = self.balanced('(', ')')?;
                if body.contains("$(") || body.contains('`') {
                    self.nested.extend(substitutions(&body, self.depth + 1)?);
                }
                self.push(HIDDEN);
            }
            Some('(') => {
                self.at += 1;
                self.parenthesized()?;
            }
            Some('{') => {
                self.at += 1;
                let body = self.balanced('{', '}')?;
                if body.contains("$(") || body.contains('`') {
                    self.nested.extend(substitutions(&body, self.depth + 1)?);
                }
                self.push(HIDDEN);
            }
            // `$'...'` rewrites escapes this does not decode.
            Some('\'') => {
                self.at += 1;
                self.single()?;
                self.push(HIDDEN);
            }
            Some(c) if c.is_ascii_alphanumeric() || "_@*#?$!-".contains(c) => {
                self.at += 2;
                if c.is_ascii_alphabetic() || c == '_' {
                    while self
                        .peek(0)
                        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
                    {
                        self.at += 1;
                    }
                }
                self.push(HIDDEN);
            }
            _ => {
                self.push('$');
                self.at += 1;
            }
        }
        Some(())
    }

    /// A `(...)` at the cursor whose text runs as commands.
    fn parenthesized(&mut self) -> Option<()> {
        if self.depth >= MAX_DEPTH {
            return None;
        }
        // Read in place: a heredoc or comment inside may hold any bracket or
        // quote, so the closing one cannot be found ahead of reading.
        let mut inside = Lexer {
            chars: self.chars,
            at: self.at + 1,
            depth: self.depth + 1,
            done: Vec::new(),
            current: Command::default(),
            word: None,
            redirect: Redirect::None,
            pending: Vec::new(),
            nested: Vec::new(),
        };
        inside.run(true)?;
        self.at = inside.at;
        self.nested.extend(inside.done);
        self.nested.extend(inside.nested);
        self.push(HIDDEN);
        Some(())
    }

    fn backtick(&mut self) -> Option<()> {
        self.at += 1;
        let mut body = String::new();
        loop {
            match self.peek(0)? {
                '`' => break,
                '\\' => {
                    let escaped = self.peek(1)?;
                    if !matches!(escaped, '$' | '`' | '\\') {
                        body.push('\\');
                    }
                    body.push(escaped);
                    self.at += 2;
                }
                other => {
                    body.push(other);
                    self.at += 1;
                }
            }
        }
        self.at += 1;
        self.nested.extend(commands(&body, self.depth + 1)?);
        self.push(HIDDEN);
        Some(())
    }

    /// The text between the bracket at the cursor and its partner, minding
    /// quotes and escapes, leaving the cursor after it.
    fn balanced(&mut self, open: char, close: char) -> Option<String> {
        let start = self.at + 1;
        let mut level = 0usize;
        let mut quote = None;
        while let Some(next) = self.peek(0) {
            match (quote, next) {
                (Some('\''), '\'') | (Some('"'), '"') => quote = None,
                (Some('\''), _) => {}
                (_, '\\') => self.at += 1,
                (None, '\'' | '"') => quote = Some(next),
                (None, c) if c == open => level += 1,
                (None, c) if c == close => {
                    level -= 1;
                    if level == 0 {
                        let body = self.chars[start..self.at].iter().collect();
                        self.at += 1;
                        return Some(body);
                    }
                }
                _ => {}
            }
            self.at += 1;
        }
        None
    }
}
