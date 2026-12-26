//! The words of a command the parser did not read, for the screen beside it.
//! Nothing here is expanded: a part only the shell could know is marked
//! [`HIDDEN`].

/// Stands in a word for text only the shell can know.
pub(super) const HIDDEN: char = '\u{1}';
/// How deep substitutions and scripts may nest.
pub(super) const MAX_DEPTH: u8 = 8;

/// The operator after a command.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Join {
    #[default]
    Then,
    And,
    Or,
    Pipe,
}

/// One simple command of the text.
#[derive(Default)]
pub(super) struct Command {
    pub(super) words: Vec<String>,
    /// Each word as it was written, quotes and all.
    pub(super) raw: Vec<String>,
    /// Files it reads through `<`.
    pub(super) inputs: Vec<String>,
    /// Whether a redirection writes somewhere that is not thrown away.
    pub(super) writes: bool,
    pub(super) join: Join,
    /// Inside a substitution or a subshell.
    pub(super) nested: bool,
    id: usize,
    /// Each heredoc it reads: the body, and whether the delimiter was quoted.
    pub(super) heredocs: Vec<(String, bool)>,
    /// The word of a `<<<`.
    pub(super) here_string: Option<String>,
    /// Commands joined by pipes share a number.
    pub(super) pipeline: usize,
    pub(super) piped_in: bool,
    /// How many subshells it stands in, inside the text it was listed from.
    pub(super) subshells: usize,
    /// Listed from inside a substitution of a later command.
    pub(super) substituted: bool,
    /// The text of a `((...))` it is, or that a `for` counts by.
    pub(super) arithmetic: Option<String>,
    /// Whether a `;;` follows it, which ends an arm of a `case`.
    pub(super) ends_arm: bool,
}

/// The commands of `text`, with those inside substitutions listed too.
/// `None` when the text does not close what it opens.
pub(super) fn commands(text: &str, depth: u8) -> Option<Vec<Command>> {
    if depth > MAX_DEPTH {
        return None;
    }
    let chars: Vec<char> = text.chars().collect();
    let mut lexer = Lexer::new(&chars, 0, depth);
    lexer.run(false)?;
    Some(lexer.done)
}

/// The commands of the substitutions in a heredoc body the shell expands.
pub(super) fn substitutions(body: &str, depth: u8) -> Option<Vec<Command>> {
    let chars: Vec<char> = body.chars().collect();
    let mut lexer = Lexer::new(&chars, 0, depth);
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
    /// The next word names a file it reads.
    Input,
    /// The next word names where it writes, or a descriptor to copy.
    Output {
        copies: bool,
    },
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
    /// Where the word being read starts.
    mark: usize,
    next_id: usize,
    redirect: Redirect,
    pending: Vec<Pending>,
    nested: Vec<Command>,
}

impl<'a> Lexer<'a> {
    fn new(chars: &'a [char], at: usize, depth: u8) -> Self {
        Lexer {
            chars,
            at,
            depth,
            done: Vec::new(),
            current: Command::default(),
            word: None,
            mark: at,
            next_id: 1,
            redirect: Redirect::None,
            pending: Vec::new(),
            nested: Vec::new(),
        }
    }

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
            Redirect::None => {
                self.current.words.push(word);
                let raw = self.chars[self.mark..self.at].iter().collect();
                self.current.raw.push(raw);
            }
            Redirect::Input => {
                if !descriptor(&word) {
                    self.current.inputs.push(word);
                }
            }
            Redirect::Output { copies } => {
                self.current.writes |= word != "/dev/null" && !(copies && descriptor(&word));
            }
            Redirect::HereString => self.current.here_string = Some(word),
            Redirect::Heredoc { strip_tabs } => self.pending.push(Pending {
                delimiter: word,
                quoted,
                strip_tabs,
                command: self.current.id,
            }),
        }
    }

    fn end_command(&mut self, join: Join) {
        self.end_word();
        let piped = join == Join::Pipe;
        let pipeline = self.current.pipeline;
        let next = Command {
            pipeline: if piped { pipeline } else { pipeline + 1 },
            piped_in: piped,
            id: self.next_id,
            subshells: self.current.subshells,
            ..Command::default()
        };
        self.next_id += 1;
        self.current.join = join;
        // A substitution runs before the command that holds it.
        self.done.append(&mut self.nested);
        self.done.push(std::mem::replace(&mut self.current, next));
    }

    /// Whether the cursor is inside `[[ ]]`, where `<` and `>` compare.
    fn comparing(&self) -> bool {
        let words = &self.current.words;
        words.iter().any(|word| word == "[[") && !words.iter().any(|word| word == "]]")
    }

    /// Whether `((` here opens an arithmetic command.
    fn arithmetic_command(&self) -> bool {
        self.peek(1) == Some('(')
            && self.word.is_none()
            && self.current.words.iter().all(|word| {
                ["for", "while", "until", "if", "elif", "then", "do", "!"].contains(&word.as_str())
            })
    }

    /// Read to the end of the text, or with `closing` to the `)` that ends a
    /// substitution.
    fn run(&mut self, closing: bool) -> Option<()> {
        let mut open = 0usize;
        while let Some(next) = self.peek(0) {
            if self.word.is_none() {
                self.mark = self.at;
            }
            match next {
                ' ' | '\t' | '\r' => {
                    self.end_word();
                    self.at += 1;
                }
                '\n' => {
                    self.end_command(Join::Then);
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
                '<' | '>' if self.comparing() => {
                    self.push(next);
                    self.at += 1;
                }
                '<' | '>' => self.redirection(next),
                '&' if self.peek(1) == Some('>') => {
                    self.end_word();
                    self.at += 1;
                }
                '|' => {
                    let or = self.peek(1) == Some('|');
                    self.end_command(if or { Join::Or } else { Join::Pipe });
                    self.at += 1 + usize::from(or || self.peek(1) == Some('&'));
                }
                '&' if self.peek(1) == Some('&') => {
                    self.end_command(Join::And);
                    self.at += 2;
                }
                ';' | '&' => {
                    self.end_command(Join::Then);
                    if next == ';' && self.peek(1) == Some(';') {
                        self.done.last_mut()?.ends_arm = true;
                    }
                    self.at += 1;
                }
                '(' if self.arithmetic_command() && self.arithmetic(0)? => {
                    let text = self.chars[self.mark..self.at].iter().collect();
                    self.current.arithmetic = Some(text);
                }
                '(' => {
                    open += 1;
                    self.end_command(Join::Then);
                    self.current.nested = true;
                    self.current.subshells = open;
                    self.at += 1;
                }
                ')' => {
                    self.end_command(Join::Then);
                    self.at += 1;
                    if closing && open == 0 {
                        return Some(());
                    }
                    open = open.saturating_sub(1);
                    self.current.nested = open > 0;
                    self.current.subshells = open;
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
        self.end_command(Join::Then);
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
        let second = self.peek(1);
        // `<>` opens for writing too.
        self.redirect = if first == '<' && second != Some('>') {
            Redirect::Input
        } else {
            Redirect::Output {
                copies: second == Some('&'),
            }
        };
        self.at += 1;
        if matches!(second, Some('>' | '&' | '|')) {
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
                .iter_mut()
                .find(|command| command.id == pending.command)?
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
}

fn descriptor(word: &str) -> bool {
    word == "-" || word.bytes().all(|byte| byte.is_ascii_digit())
}

#[path = "workspace_contained_entry_unread_expansions.rs"]
mod expansions;
