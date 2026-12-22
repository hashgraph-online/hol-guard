//! The expansions the lexer beside it steps over, keeping what they run.

use super::{commands, substitutions, Command, Lexer, HIDDEN, MAX_DEPTH};

impl Lexer<'_> {
    fn nest(&mut self, mut found: Vec<Command>) {
        for command in &mut found {
            command.nested = true;
        }
        self.nested.append(&mut found);
    }

    /// Step over the arithmetic whose `((` starts `ahead` of the cursor.
    /// `Some(false)` when it does not close as `))`, so it is a substitution
    /// or a group that holds a subshell, and the cursor stays.
    pub(super) fn arithmetic(&mut self, ahead: usize) -> Option<bool> {
        let start = self.at;
        self.at += ahead;
        let body = self.balanced('(', ')')?;
        if !wraps(&body) {
            self.at = start;
            return Some(false);
        }
        // Arithmetic spells a number; only a substitution inside runs.
        if body.contains("$(") || body.contains('`') {
            self.nest(substitutions(&body, self.depth + 1)?);
        }
        Some(true)
    }

    pub(super) fn dollar(&mut self) -> Option<()> {
        match self.peek(1) {
            Some('(') if self.peek(2) == Some('(') && self.arithmetic(1)? => {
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
                    self.nest(substitutions(&body, self.depth + 1)?);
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
    pub(super) fn parenthesized(&mut self) -> Option<()> {
        if self.depth >= MAX_DEPTH {
            crate::pretool::screen_trace::step("wc_entry_unread_expansions:77");
            return None;
        }
        // Read in place: a heredoc or comment inside may hold any bracket or
        // quote, so the closing one cannot be found ahead of reading.
        let mut inside = Lexer::new(self.chars, self.at + 1, self.depth + 1);
        inside.run(true)?;
        self.at = inside.at;
        self.nest(inside.done);
        self.push(HIDDEN);
        Some(())
    }

    pub(super) fn backtick(&mut self) -> Option<()> {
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
        self.nest(commands(&body, self.depth + 1)?);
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

/// Whether one bracket pair spans the whole of `body`.
fn wraps(body: &str) -> bool {
    if !body.starts_with('(') || !body.ends_with(')') {
        return false;
    }
    let mut level = 0usize;
    for (at, character) in body.char_indices() {
        match character {
            '(' => level += 1,
            ')' => {
                level = level.saturating_sub(1);
                if level == 0 {
                    return at + 1 == body.len();
                }
            }
            _ => {}
        }
    }
    false
}
