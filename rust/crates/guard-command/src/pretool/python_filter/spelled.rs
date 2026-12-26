//! Which files a Python program that opens files can name.
//!
//! The program passes the same lexer, word and import screen as a filter,
//! with `open(...)` and `Path(...)` taken as well. Each of those must be given
//! a path the source spells out: literals and names joined by `/` or `+`,
//! where a name counts only when nothing in the program could give it another
//! value. A path that arrives any other way, such as from an argument, a
//! listing or a function parameter, leaves the program unread.

use super::program::{imports_allowed, lex, mark, word, words_allowed, Token};
use std::cell::Cell;
use std::collections::{HashMap, HashSet};

#[path = "spelled_tokens.rs"]
mod spelled_tokens;
use spelled_tokens::{joined_lines, plain_token};

/// What a program can open and every string it holds.
pub(in crate::pretool) struct Spelled {
    pub(in crate::pretool) paths: Vec<String>,
    pub(in crate::pretool) literals: Vec<String>,
}

/// Attributes that open or create the file their path names.
const OPENING: &[&str] = &[
    "mkdir",
    "open",
    "read_bytes",
    "read_text",
    "touch",
    "write_bytes",
    "write_text",
];

/// Attributes that list a folder, give a file another name, or lead from one
/// path to another the source does not spell.
const LEADING_ELSEWHERE: &[&str] = &[
    "absolute",
    "chmod",
    "copy_into",
    "cwd",
    "expanduser",
    "glob",
    "hardlink_to",
    "home",
    "iterdir",
    "joinpath",
    "lchmod",
    "link_to",
    "move",
    "move_into",
    "parent",
    "parents",
    "readlink",
    "rename",
    "resolve",
    "rglob",
    "rmdir",
    "symlink_to",
    "unlink",
    "walk",
];

/// The most values one name or expression may stand for.
const MAX_VALUES: usize = 64;

/// The most tokens read, and the most terms followed to settle every path.
const MAX_TOKENS: usize = 8_000;
const MAX_TERMS: usize = 20_000;

/// The longest path followed, and the most bytes all joined paths may hold: a
/// short program can join a long string to itself many times over.
const MAX_PATH_BYTES: usize = 4_096;
const MAX_JOINED_BYTES: usize = 1 << 20;

/// The paths `program` can open and the strings it holds, or `None` when the
/// source does not settle them.
pub(in crate::pretool) fn spelled(program: &str) -> Option<Spelled> {
    if program.contains(['\0', '\x0c', '\r'])
        || program
            .split('\n')
            .take(2)
            .any(|line| line.contains("coding"))
    {
        return None;
    }
    let tokens = lex(program)?;
    if tokens.len() > MAX_TOKENS
        || !tokens.iter().all(plain_token)
        || !words_allowed(&tokens, true)
        || !imports_allowed(&tokens, true)
    {
        return None;
    }
    let literals = tokens
        .iter()
        .filter_map(|token| match token {
            Token::Text(literal) => Some(literal.source.clone()),
            _ => None,
        })
        .collect();
    let reader = Reader::new(joined_lines(tokens)?)?;
    let mut paths = Vec::new();
    for index in 0..reader.tokens.len() {
        if !reader.member_allowed(index) {
            return None;
        }
        paths.extend(reader.opened_at(index)?);
    }
    Some(Spelled { paths, literals })
}

struct Reader {
    tokens: Vec<Token>,
    /// The partner of each bracket.
    partners: HashMap<usize, usize>,
    /// Where each name is given a value by a plain statement.
    bindings: HashMap<String, Vec<usize>>,
    /// Names with an occurrence that could give them another value.
    unsettled: HashSet<String>,
    /// Terms followed so far.
    followed: Cell<usize>,
    /// Bytes of the paths spelled so far.
    joined: Cell<usize>,
}

impl Reader {
    fn new(tokens: Vec<Token>) -> Option<Self> {
        let mut partners = HashMap::new();
        let mut open = Vec::new();
        for (index, token) in tokens.iter().enumerate() {
            match token {
                Token::Mark('(' | '[' | '{') => open.push(index),
                Token::Mark(')' | ']' | '}') => {
                    let start = open.pop()?;
                    partners.insert(start, index);
                    partners.insert(index, start);
                }
                _ => {}
            }
        }
        let mut reader = Self {
            tokens,
            partners,
            bindings: HashMap::new(),
            unsettled: HashSet::new(),
            followed: Cell::new(0),
            joined: Cell::new(0),
        };
        for index in 0..reader.tokens.len() {
            let Some(name) = reader.name(index).map(str::to_owned) else {
                continue;
            };
            if reader.binds(index) {
                reader.bindings.entry(name).or_default().push(index);
            } else if !reader.only_reads(index) {
                reader.unsettled.insert(name);
            }
        }
        Some(reader)
    }

    fn mark(&self, index: usize, expected: char) -> bool {
        mark(&self.tokens, index, expected)
    }

    fn mark_before(&self, index: usize, expected: char) -> bool {
        index > 0 && self.mark(index - 1, expected)
    }

    fn end(&self, index: usize) -> bool {
        matches!(self.tokens.get(index), None | Some(Token::End))
    }

    /// The word at `index` when it stands for a value rather than a member.
    fn name(&self, index: usize) -> Option<&str> {
        word(&self.tokens, index).filter(|_| !self.mark_before(index, '.'))
    }

    /// A statement `NAME = EXPRESSION` whose expression this reader follows.
    fn binds(&self, index: usize) -> bool {
        (index == 0 || self.end(index - 1))
            && self.mark(index + 1, '=')
            && !self.mark(index + 2, '=')
            && self
                .expression_end(index + 2)
                .is_some_and(|end| self.end(end))
    }

    /// An occurrence that cannot give the name a value: a member read, a term
    /// of a path, a whole f-string field, or a whole call argument.
    fn only_reads(&self, index: usize) -> bool {
        if self.mark(index + 1, '.') || self.is_path_term(index) {
            return true;
        }
        if index > 0 && self.tokens[index - 1] == Token::Field {
            return matches!(
                self.tokens.get(index + 1),
                Some(Token::Field | Token::Mark('!' | ':'))
            );
        }
        if !(self.mark_before(index, '(') || self.mark_before(index, ','))
            || !(self.mark(index + 1, ')') || self.mark(index + 1, ','))
        {
            return false;
        }
        self.enclosing(index).is_some_and(|open| self.calls(open))
    }

    /// Whether the parenthesis at `open` holds the arguments of a call, none
    /// of which is a `lambda` or a generator with names of its own.
    fn calls(&self, open: usize) -> bool {
        const NOT_CALLED: &[&str] = &[
            "and", "as", "assert", "await", "del", "elif", "else", "except", "for", "from", "if",
            "import", "in", "is", "lambda", "not", "or", "raise", "return", "while", "with",
            "yield",
        ];
        let called = open > 0
            && self.mark(open, '(')
            && word(&self.tokens, open - 1)
                .is_some_and(|name| self.mark_before(open - 1, '.') || !NOT_CALLED.contains(&name))
            && !(open > 1
                && matches!(word(&self.tokens, open - 2), Some("def" | "class" | "type")));
        let Some(&close) = self.partners.get(&open) else {
            return false;
        };
        called
            && !(open..close)
                .any(|index| matches!(word(&self.tokens, index), Some("lambda" | "for" | "async")))
    }

    fn enclosing(&self, index: usize) -> Option<usize> {
        let mut at = index;
        while at > 0 {
            at -= 1;
            match self.tokens[at] {
                Token::Mark(')' | ']' | '}') => at = *self.partners.get(&at)?,
                Token::Mark('(' | '[' | '{') => return Some(at),
                _ => {}
            }
        }
        None
    }

    /// Whether the name at `index` is a term of an argument to `open` or
    /// `Path`, or of the expression a followed statement binds.
    fn is_path_term(&self, index: usize) -> bool {
        let mut start = index;
        while start > 1
            && (self.mark_before(start, '/') || self.mark_before(start, '+'))
            && self.term_start(start - 2).is_some()
        {
            start = self.term_start(start - 2).unwrap_or(start);
        }
        if self.mark_before(start, '(') && start > 1 && self.opens_or_paths(start - 2) {
            return self
                .expression_end(start)
                .is_some_and(|end| end > index && (self.mark(end, ')') || self.mark(end, ',')));
        }
        start > 1 && self.mark_before(start, '=') && self.binds(start - 2)
    }

    /// Where the term ending at `last` starts.
    fn term_start(&self, last: usize) -> Option<usize> {
        match self.tokens.get(last)? {
            Token::Text(_) | Token::Word(_) => Some(last),
            Token::Mark(')') => {
                let open = *self.partners.get(&last)?;
                self.path_call(open).map(|word| {
                    if self.mark_before(word, '.') {
                        word - 2
                    } else {
                        word
                    }
                })
            }
            _ => None,
        }
    }

    /// The `Path` word whose arguments the parenthesis at `open` holds.
    fn path_call(&self, open: usize) -> Option<usize> {
        let index = open.checked_sub(1)?;
        (self.mark(open, '(') && self.is_path_word(index)).then_some(index)
    }

    /// `Path`, or the `Path` of `pathlib.Path`.
    fn is_path_word(&self, index: usize) -> bool {
        word(&self.tokens, index) == Some("Path")
            && (!self.mark_before(index, '.')
                || (index > 1 && self.name(index - 2) == Some("pathlib")))
    }

    fn opens_or_paths(&self, index: usize) -> bool {
        self.name(index) == Some("open") || self.is_path_word(index)
    }

    /// The index after the term at `index`: a literal, a name, or `Path(...)`.
    fn term_end(&self, index: usize) -> Option<usize> {
        if matches!(self.tokens.get(index), Some(Token::Text(literal)) if literal.exact) {
            return Some(index + 1);
        }
        let index = if self.name(index) == Some("pathlib") && self.mark(index + 1, '.') {
            index + 2
        } else {
            index
        };
        if self.is_path_word(index) {
            let close = *self.partners.get(&(index + 1))?;
            return (self.mark(index + 1, '(') && self.expression_end(index + 2) == Some(close))
                .then_some(close + 1);
        }
        let name = self.name(index)?;
        (name != "open").then_some(index + 1)
    }

    /// The index after `term (('/' | '+') term)*` at `index`.
    fn expression_end(&self, index: usize) -> Option<usize> {
        let mut at = self.term_end(index)?;
        while self.mark(at, '/') || self.mark(at, '+') {
            at = self.term_end(at + 1)?;
        }
        Some(at)
    }

    /// Every path the expression at `index` can stand for. `seen` holds the
    /// names being followed, so a name built from itself has no answer.
    fn values(&self, index: usize, seen: &mut Vec<String>) -> Option<Vec<String>> {
        let mut values = self.term_values(index, seen)?;
        let mut at = self.term_end(index)?;
        let mut joined_by = None;
        while let Some(join) = ['/', '+'].into_iter().find(|join| self.mark(at, *join)) {
            // Python adds strings and joins paths; one expression doing both
            // is not one this reader orders.
            if *joined_by.get_or_insert(join) != join {
                return None;
            }
            let next = self.term_values(at + 1, seen)?;
            at = self.term_end(at + 1)?;
            let mut joined = Vec::new();
            for (left, right) in values
                .iter()
                .flat_map(|left| next.iter().map(move |right| (left, right)))
            {
                self.counted(left.len() + right.len() + 1)?;
                joined.push(match join {
                    '/' if right.starts_with('/') => right.clone(),
                    '/' => format!("{left}/{right}"),
                    _ => format!("{left}{right}"),
                });
                if joined.len() > MAX_VALUES {
                    return None;
                }
            }
            values = joined;
        }
        Some(values)
    }

    /// Counts a path of `bytes` before it is built, unless it is too long or
    /// the paths together hold too much.
    fn counted(&self, bytes: usize) -> Option<()> {
        self.joined.set(self.joined.get().saturating_add(bytes));
        (bytes <= MAX_PATH_BYTES && self.joined.get() <= MAX_JOINED_BYTES).then_some(())
    }

    fn term_values(&self, index: usize, seen: &mut Vec<String>) -> Option<Vec<String>> {
        if let Some(Token::Text(literal)) = self.tokens.get(index) {
            self.counted(literal.source.len())?;
            return literal.exact.then(|| vec![literal.source.clone()]);
        }
        self.followed.set(self.followed.get() + 1);
        if self.followed.get() > MAX_TERMS || seen.len() >= MAX_VALUES {
            return None;
        }
        let end = self.term_end(index)?;
        if self.mark(end - 1, ')') {
            return self.values(*self.partners.get(&(end - 1))? + 1, seen);
        }
        let name = self.name(index)?;
        if self.unsettled.contains(name) || seen.iter().any(|other| other == name) {
            return None;
        }
        seen.push(name.to_owned());
        let mut values = Vec::new();
        for &binding in self.bindings.get(name)? {
            values.extend(self.values(binding + 2, seen)?);
            if values.len() > MAX_VALUES {
                return None;
            }
        }
        seen.pop();
        Some(values)
    }

    /// The paths a call at `index` opens or builds: none for any other token,
    /// `None` when it opens or builds one the source does not spell.
    fn opened_at(&self, index: usize) -> Option<Vec<String>> {
        let none = Some(Vec::new());
        let Some(name) = word(&self.tokens, index) else {
            return none;
        };
        if self.mark_before(index, '.') && OPENING.contains(&name) {
            return self.receiver(index);
        }
        let opens = self.name(index) == Some("open");
        if !opens && name != "Path" {
            return none;
        }
        if !opens && self.path_import(index) {
            return none;
        }
        let named_here =
            index > 0 && matches!(word(&self.tokens, index - 1), Some("def" | "class" | "as"));
        if named_here || !(opens || self.is_path_word(index)) || !self.mark(index + 1, '(') {
            return None;
        }
        let end = self.expression_end(index + 2)?;
        if !(self.mark(end, ')') || (opens && self.mark(end, ','))) {
            return None;
        }
        self.values(index + 2, &mut Vec::new())
    }

    /// `Path` in `from pathlib import Path`, alone.
    fn path_import(&self, index: usize) -> bool {
        index > 2
            && word(&self.tokens, index - 1) == Some("import")
            && word(&self.tokens, index - 2) == Some("pathlib")
            && word(&self.tokens, index - 3) == Some("from")
            && self.end(index + 1)
    }

    /// The paths of what stands before the member at `index`, which must be a
    /// spelled name or `Path(...)`.
    fn receiver(&self, index: usize) -> Option<Vec<String>> {
        let last = index.checked_sub(2)?;
        let start = match &self.tokens[last] {
            Token::Word(_) => self.name(last).map(|_| last)?,
            Token::Mark(')') => self.path_call(*self.partners.get(&last)?)?,
            _ => return None,
        };
        self.term_values(start, &mut Vec::new())
    }

    /// Whether the member at `index` keeps every path one the source spells.
    /// `text.replace(old, new)` edits a string, while `path.replace(target)`
    /// renames a file; `values.copy()` copies a value, while
    /// `path.copy(target)` writes a file.
    fn member_allowed(&self, index: usize) -> bool {
        let Some(name) = word(&self.tokens, index).filter(|_| self.mark_before(index, '.')) else {
            return true;
        };
        match name {
            "copy" => self.mark(index + 1, '(') && self.mark(index + 2, ')'),
            "replace" => self.mark(index + 1, '(') && self.two_arguments(index + 1),
            _ => !LEADING_ELSEWHERE.contains(&name) && !name.starts_with("with_"),
        }
    }

    fn two_arguments(&self, open: usize) -> bool {
        let Some(&close) = self.partners.get(&open) else {
            return false;
        };
        let mut arguments = 0;
        let mut at = open + 1;
        while at < close {
            // `*names` may hold any number of arguments.
            if self.mark(at, '*') || word(&self.tokens, at) == Some("for") {
                return false;
            }
            arguments += 1;
            while at < close && !self.mark(at, ',') {
                if matches!(self.tokens[at], Token::Mark('(' | '[' | '{')) {
                    let Some(&end) = self.partners.get(&at) else {
                        return false;
                    };
                    at = end;
                }
                at += 1;
            }
            at += 1;
        }
        arguments >= 2
    }
}

#[cfg(test)]
#[path = "spelled_tests.rs"]
mod tests;
