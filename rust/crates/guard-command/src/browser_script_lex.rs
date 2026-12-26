//! Splits a page script into tokens for the read-only proof (`browser_script_reads.rs`).
//!
//! The lexer accepts a plain subset and gives up on anything where Guard and a browser could read
//! the same text differently: a slash that may start a division or a pattern, an HTML-style
//! comment, an escape in a name, a line separator that is not a newline. Giving up means the
//! script is not proven, so it keeps the answer it has today.

/// The longest script the proof reads.
const MAX_SCRIPT_BYTES: usize = 16 * 1024;
const MAX_NESTING: usize = 48;

/// Words with a meaning of their own that a proven script may use.
const KEYWORDS: [&str; 30] = [
    "async",
    "await",
    "break",
    "case",
    "catch",
    "const",
    "continue",
    "default",
    "do",
    "else",
    "false",
    "finally",
    "for",
    "function",
    "if",
    "in",
    "instanceof",
    "let",
    "new",
    "null",
    "of",
    "return",
    "switch",
    "throw",
    "true",
    "try",
    "typeof",
    "var",
    "void",
    "while",
];
/// Keywords that are a value, so what follows them is an operator.
const VALUES: [&str; 3] = ["true", "false", "null"];
/// Keywords in one place and names in another.
const CONTEXTUAL: [&str; 3] = ["async", "await", "let"];
/// Operators, longest first.
const OPERATORS: [&str; 54] = [
    ">>>=", ">>>", "...", "===", "!==", "**=", "<<=", ">>=", "&&=", "||=", "??=", "=>", "==", "!=",
    "<=", ">=", "&&", "||", "??", "?.", "++", "--", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=",
    "**", "<<", ">>", "{", "}", "(", ")", "[", "]", ";", ",", "<", ">", "+", "-", "*", "%", "&",
    "|", "^", "!", "~", "?", ":",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Kind {
    Keyword(&'static str),
    Name(String),
    Text,
    Number,
    Pattern,
    Op(&'static str),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Token {
    pub kind: Kind,
    /// A new line starts between this token and the one before it.
    pub after_newline: bool,
    /// The token is quoted text that starts with a path on the page's own site, such as `/api/items`.
    pub own_path: bool,
}

impl Token {
    pub(crate) fn is(&self, op: &str) -> bool {
        matches!(self.kind, Kind::Op(own) if own == op)
    }

    pub(crate) fn is_word(&self, word: &str) -> bool {
        matches!(self.kind, Kind::Keyword(own) if own == word)
    }

    pub(crate) fn name(&self) -> Option<&str> {
        match &self.kind {
            Kind::Name(name) => Some(name),
            _ => None,
        }
    }

    /// Whether a value can end with this token.
    pub(crate) fn ends_value(&self) -> bool {
        match &self.kind {
            Kind::Name(_) | Kind::Text | Kind::Number | Kind::Pattern => true,
            Kind::Keyword(word) => VALUES.contains(word),
            Kind::Op(op) => matches!(*op, ")" | "]" | "}" | "++" | "--"),
        }
    }
}

/// The tokens of `script`, or nothing when it is too long or not in the subset.
pub(crate) fn tokens(script: &str) -> Option<Vec<Token>> {
    let odd = |c: char| matches!(c, '\u{2028}' | '\u{2029}' | '\u{feff}') || c == '\0';
    if script.len() > MAX_SCRIPT_BYTES
        || script.contains(odd)
        || script.contains("<!--")
        || script.contains("-->")
    {
        return None;
    }
    let mut lexer = Lexer {
        rest: script,
        tokens: Vec::new(),
        opened: Vec::new(),
        newline: false,
        depth: 0,
    };
    lexer.run(false)?;
    lexer.opened.is_empty().then_some(lexer.tokens)
}

/// Whether a text starts with a path on the page's own site. A browser reads `//host` and `/\\host`
/// as another site and drops tabs, so the character after the slash has to be a plain one.
fn starts_own_path(text: &str) -> bool {
    let mut start = text.chars();
    start.next() == Some('/') && start.next().is_some_and(|c| c.is_ascii_alphanumeric())
}

struct Lexer<'a> {
    rest: &'a str,
    tokens: Vec<Token>,
    /// Where each group that is still open started.
    opened: Vec<usize>,
    newline: bool,
    /// How many `${` surround this place.
    depth: usize,
}

impl Lexer<'_> {
    fn push(&mut self, kind: Kind) {
        let after_newline = std::mem::take(&mut self.newline);
        self.tokens.push(Token {
            kind,
            after_newline,
            own_path: false,
        });
    }

    fn mark_own_path(&mut self, own_path: bool) {
        if let Some(token) = self.tokens.last_mut() {
            token.own_path = own_path;
        }
    }

    fn take(&mut self, bytes: usize) -> &str {
        let (taken, rest) = self.rest.split_at(bytes);
        self.rest = rest;
        taken
    }

    /// Reads to the end, or to the `}` that closes a `${`.
    fn run(&mut self, inside_text: bool) -> Option<()> {
        let base = self.opened.len();
        while let Some(first) = self.rest.chars().next() {
            match first {
                '\n' | '\r' => {
                    self.newline = true;
                    self.take(1);
                }
                ' ' | '\t' => {
                    self.take(1);
                }
                '}' if inside_text && self.opened.len() == base => {
                    self.take(1);
                    return Some(());
                }
                '/' => self.slash()?,
                '"' | '\'' => {
                    let own_path = starts_own_path(&self.rest[1..]);
                    self.quoted(first)?;
                    self.push(Kind::Text);
                    self.mark_own_path(own_path);
                }
                '`' => self.template()?,
                'a'..='z' | 'A'..='Z' | '_' | '$' => self.word()?,
                '0'..='9' => self.number()?,
                '.' if self.rest[1..].starts_with(|c: char| c.is_ascii_digit()) => self.number()?,
                _ => self.operator()?,
            }
        }
        (!inside_text).then_some(())
    }

    fn word(&mut self) -> Option<()> {
        let end = self
            .rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '$'))
            .unwrap_or(self.rest.len());
        let word = self.take(end).to_owned();
        // After a dot, a word with a meaning of its own is an ordinary name.
        let member = self.tokens.last().is_some_and(|t| t.is(".") || t.is("?."));
        // Outside the head of a loop `of` is a name, and a slash after it divides.
        let plain = member || (word == "of" && !self.follows_loop_binding());
        let keyword = KEYWORDS.iter().find(|known| !plain && **known == word);
        self.push(keyword.map_or(Kind::Name(word), |known| Kind::Keyword(known)));
        // An escaped or non-ASCII letter would go on with the name.
        self.rest
            .chars()
            .next()
            .is_none_or(|next| next.is_ascii() && next != '\\')
            .then_some(())
    }

    /// Whether the tokens end with `for (const x`, or with a pattern in the place of `x`.
    fn follows_loop_binding(&self) -> bool {
        let Some(last) = self.tokens.len().checked_sub(1) else {
            return false;
        };
        let binding = match &self.tokens[last].kind {
            Kind::Name(_) => Some(last),
            Kind::Op("]" | "}") => self.group_start(last),
            _ => None,
        };
        binding.and_then(|at| at.checked_sub(3)).is_some_and(|at| {
            let declares = &self.tokens[at + 2];
            self.tokens[at].is_word("for")
                && self.tokens[at + 1].is("(")
                && ["const", "let", "var"]
                    .iter()
                    .any(|word| declares.is_word(word))
        })
    }

    fn number(&mut self) -> Option<()> {
        let digits = |text: &str| {
            text.find(|c: char| !(c.is_ascii_digit() || c == '.'))
                .unwrap_or(text.len())
        };
        let end = digits(self.rest);
        let number = self.take(end);
        // `08`, `1..x` and the like are read in more than one way.
        if number.matches('.').count() > 1
            || number.ends_with('.')
            || (number.len() > 1 && number.starts_with('0') && !number.starts_with("0."))
        {
            return None;
        }
        self.push(Kind::Number);
        self.rest
            .chars()
            .next()
            .is_none_or(|next| next.is_ascii() && !next.is_ascii_alphanumeric() && next != '_')
            .then_some(())
    }

    /// Skips a string up to its closing `quote`, which is taken too.
    fn quoted(&mut self, quote: char) -> Option<()> {
        self.take(1);
        loop {
            let next = self.rest.chars().next()?;
            match next {
                '\\' => {
                    self.take(1);
                    let escaped = self.rest.chars().next()?;
                    self.take(escaped.len_utf8());
                }
                '\n' | '\r' => return None,
                _ => {
                    self.take(next.len_utf8());
                    if next == quote {
                        return Some(());
                    }
                }
            }
        }
    }

    /// A template reads as its parts joined in brackets: `` `a${b}` `` is `(text + (b))`.
    fn template(&mut self) -> Option<()> {
        self.depth += 1;
        if self.depth > MAX_NESTING {
            return None;
        }
        self.take(1);
        self.push(Kind::Op("("));
        self.push(Kind::Text);
        loop {
            let next = self.rest.chars().next()?;
            if next == '`' {
                self.take(1);
                break;
            }
            if self.rest.starts_with("${") {
                self.take(2);
                self.push(Kind::Op("+"));
                self.push(Kind::Op("("));
                self.run(true)?;
                self.push(Kind::Op(")"));
                continue;
            }
            self.take(next.len_utf8());
            if next == '\\' {
                let escaped = self.rest.chars().next()?;
                self.take(escaped.len_utf8());
            }
        }
        self.push(Kind::Op(")"));
        self.depth -= 1;
        Some(())
    }

    /// A comment, a division or a pattern.
    fn slash(&mut self) -> Option<()> {
        if self.rest.starts_with("//") {
            let end = self.rest.find(['\n', '\r']).unwrap_or(self.rest.len());
            self.take(end);
            return Some(());
        }
        if self.rest.starts_with("/*") {
            let end = self.rest.find("*/")?;
            // `/*/` does not close itself.
            let end = if end < 2 {
                2 + self.rest[2..].find("*/")?
            } else {
                end
            };
            let comment = self.take(end + 2);
            if comment.contains(['\n', '\r']) {
                self.newline = true;
            }
            return Some(());
        }
        let divides = match self.tokens.last() {
            None => false,
            // After a block a pattern starts; after an object it is a division.
            Some(last) if last.is("}") || last.is("++") || last.is("--") => return None,
            // Each of these is also an ordinary name in some places, and then the slash divides.
            Some(last) if CONTEXTUAL.iter().any(|word| last.is_word(word)) => return None,
            Some(last) if last.is(")") => {
                let opener = self.group_start(self.tokens.len() - 1)?;
                let before = opener.checked_sub(1).map(|at| &self.tokens[at].kind);
                // `if (x) /a/` starts a pattern.
                if matches!(before, Some(Kind::Keyword(_))) {
                    return None;
                }
                true
            }
            Some(last) => last.ends_value(),
        };
        if divides {
            return self.operator_from(&["/=", "/"]);
        }
        self.pattern()
    }

    fn pattern(&mut self) -> Option<()> {
        self.take(1);
        let mut in_class = false;
        loop {
            let next = self.rest.chars().next()?;
            self.take(next.len_utf8());
            match next {
                '\n' | '\r' => return None,
                '\\' => {
                    let escaped = self.rest.chars().next()?;
                    if matches!(escaped, '\n' | '\r') {
                        return None;
                    }
                    self.take(escaped.len_utf8());
                }
                '[' => in_class = true,
                ']' => in_class = false,
                '/' if !in_class => break,
                _ => {}
            }
        }
        let flags = self
            .rest
            .find(|c: char| !c.is_ascii_lowercase())
            .unwrap_or(self.rest.len());
        self.take(flags);
        self.push(Kind::Pattern);
        self.rest
            .chars()
            .next()
            .is_none_or(|next| next.is_ascii() && !next.is_ascii_alphanumeric())
            .then_some(())
    }

    /// Where the group that the closing token `end` belongs to starts.
    fn group_start(&self, end: usize) -> Option<usize> {
        let mut depth = 0_usize;
        for at in (0..=end).rev() {
            match self.tokens[at].kind {
                Kind::Op(")" | "]" | "}") => depth += 1,
                Kind::Op("(" | "[" | "{") => {
                    depth = depth.checked_sub(1)?;
                    if depth == 0 {
                        return Some(at);
                    }
                }
                _ => {}
            }
        }
        None
    }

    fn operator(&mut self) -> Option<()> {
        // `a?.5:b` is a choice, not a member of `a`.
        let choice =
            self.rest.starts_with("?.") && self.rest[2..].starts_with(|c: char| c.is_ascii_digit());
        if choice {
            return self.operator_from(&["?"]);
        }
        if self.rest.starts_with('.') && !self.rest.starts_with("...") {
            return self.operator_from(&["."]);
        }
        if self.rest.starts_with('=')
            && !self.rest.starts_with("==")
            && !self.rest.starts_with("=>")
        {
            return self.operator_from(&["="]);
        }
        self.operator_from(&OPERATORS)
    }

    fn operator_from(&mut self, known: &[&'static str]) -> Option<()> {
        let op = known.iter().find(|op| self.rest.starts_with(**op))?;
        match *op {
            "(" | "[" | "{" => {
                self.opened.push(self.tokens.len());
                if self.opened.len() > MAX_NESTING {
                    return None;
                }
            }
            ")" | "]" | "}" => {
                let start = self.opened.pop()?;
                let pair = match self.tokens[start].kind {
                    Kind::Op("(") => ")",
                    Kind::Op("[") => "]",
                    _ => "}",
                };
                if pair != *op {
                    return None;
                }
            }
            _ => {}
        }
        self.take(op.len());
        self.push(Kind::Op(op));
        Some(())
    }
}

/// Whether the value at `at` is one text, number, `true` or `false`, and nothing goes on from it.
pub(crate) fn is_fixed_value(tokens: &[Token], at: usize) -> bool {
    let plain = tokens.get(at).is_some_and(|value| {
        matches!(
            value.kind,
            Kind::Text | Kind::Number | Kind::Keyword("true" | "false")
        )
    });
    // On a new line a word starts the next statement, except the two that are operators.
    let ends = |next: &Token| match &next.kind {
        Kind::Op(op) => matches!(*op, ";" | "," | ")" | "}"),
        Kind::Name(_) => next.after_newline,
        Kind::Keyword(word) => next.after_newline && !matches!(*word, "in" | "instanceof"),
        _ => false,
    };
    plain && tokens.get(at + 1).is_none_or(ends)
}
