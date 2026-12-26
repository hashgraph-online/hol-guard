//! SBP-T039: proves that a page script only reads the page and returns a value (PRD C4).
//!
//! The proof is a closed list. A script passes when every name in it is one of its own, or a word
//! `browser_script_words.rs` lists, and nothing in it writes outside its own variables. So there is
//! no network, storage, event, change to the page or code made from text: none of those words is
//! listed. What the proof cannot follow, such as a name worked out while the script runs, makes the
//! script unproven, and an unproven script keeps the answer it has today.
//!
//! - A script's own name counts only where it is in scope. `(fetch => 1)(); fetch(u)` declares a
//!   `fetch` in one place and calls the browser's in another.
//! - A name declared outside every function would stay behind on the page, so it is unproven.
//! - `location` is only read one part at a time, because `location.replace` opens an address.
//! - The page can put its own code behind any listed word. That code can do nothing the page could
//!   not do on its own, and the text it sees is what the leak check reads in every script.

use crate::browser_script_lex::{is_fixed_value, tokens, Kind, Token};

#[path = "browser_script_words.rs"]
mod words;

/// Whether `script` only reads the page it runs on.
#[must_use]
pub fn only_reads_page(script: &str) -> bool {
    proven(script, false)
}

/// Whether `script` reads the page, or acts on it the way a person with a mouse and a keyboard
/// does, and asks for nothing but a fixed path. It is the rule for the agent's own local app
/// (PRD C5): such a script cannot carry what it reads to another place. A script that sends a form
/// itself, or a request with a body, keeps its question.
#[must_use]
pub fn stays_on_page(script: &str) -> bool {
    proven(script, true)
}

fn proven(script: &str, acts: bool) -> bool {
    tokens(script).is_some_and(|tokens| !tokens.is_empty() && Proof::holds(&tokens, acts).is_some())
}

/// A name the script declares, and the tokens between which it means that.
struct Own<'a> {
    name: &'a str,
    from: usize,
    to: usize,
    /// Where its value is set to a plain number, for a loop counter.
    counter: Option<usize>,
}

struct Proof<'a> {
    tokens: &'a [Token],
    /// Whether the script may also act on the page (`stays_on_page`).
    acts: bool,
    /// The bracket that closes the one at this place.
    close: Vec<usize>,
    /// The bracket this place is directly inside.
    inside: Vec<Option<usize>>,
    own: Vec<Own<'a>>,
    /// Places that declare a name and were checked with their declaration.
    declared: Vec<bool>,
    /// Opening brackets of function bodies.
    bodies: Vec<usize>,
}

impl<'a> Proof<'a> {
    fn holds(tokens: &'a [Token], acts: bool) -> Option<()> {
        let mut proof = Self {
            tokens,
            acts,
            close: vec![usize::MAX; tokens.len()],
            inside: vec![None; tokens.len()],
            own: Vec::new(),
            declared: vec![false; tokens.len()],
            bodies: Vec::new(),
        };
        proof.pair_brackets()?;
        for at in 0..tokens.len() {
            proof.function_at(at)?;
        }
        for at in 0..tokens.len() {
            proof.declaration_at(at)?;
        }
        (0..tokens.len()).try_for_each(|at| proof.check(at))
    }

    fn pair_brackets(&mut self) -> Option<()> {
        let mut open = Vec::new();
        for at in 0..self.tokens.len() {
            if self.any(at, &[")", "]", "}"]) {
                self.close[open.pop()?] = at;
            }
            self.inside[at] = open.last().copied();
            if self.any(at, &["(", "[", "{"]) {
                open.push(at);
            }
        }
        open.is_empty().then_some(())
    }

    fn any(&self, at: usize, ops: &[&str]) -> bool {
        self.tokens
            .get(at)
            .is_some_and(|token| ops.iter().any(|op| token.is(op)))
    }

    fn word(&self, at: usize, words: &[&str]) -> bool {
        self.tokens
            .get(at)
            .is_some_and(|token| words.iter().any(|word| token.is_word(word)))
    }

    fn name(&self, at: usize) -> Option<&'a str> {
        self.tokens.get(at)?.name()
    }

    /// The bracket that the closing one at `at` belongs to.
    fn opener(&self, at: usize) -> Option<usize> {
        self.close.iter().position(|close| *close == at)
    }

    /// Whether a new statement starts at `at` with no semicolon before it.
    fn new_statement(&self, at: usize) -> bool {
        let starts = match &self.tokens[at].kind {
            Kind::Keyword(word) => !matches!(*word, "in" | "instanceof" | "of"),
            Kind::Op(op) => matches!(*op, "{" | "++" | "--" | "!" | "~"),
            _ => true,
        };
        at > 0 && self.tokens[at].after_newline && self.tokens[at - 1].ends_value() && starts
    }

    /// Where the expression that starts at `at` ends, not counting the place itself.
    fn expression_end(&self, start: usize) -> usize {
        let (mut at, mut choices) = (start, 0_usize);
        while at < self.tokens.len() {
            if self.any(at, &[",", ";", ")", "]", "}"]) || (at > start && self.new_statement(at)) {
                break;
            }
            if self.any(at, &["?"]) {
                choices += 1;
            } else if self.any(at, &[":"]) {
                if choices == 0 {
                    break;
                }
                choices -= 1;
            }
            at = self.after(at);
        }
        at
    }

    /// The place after `at`, stepping over a whole bracket.
    fn after(&self, at: usize) -> usize {
        let close = self.close[at];
        if close == usize::MAX {
            at + 1
        } else {
            close + 1
        }
    }

    fn declare(&mut self, at: usize, from: usize, to: usize) -> Option<()> {
        self.own.push(Own {
            name: self.name(at)?,
            from,
            to,
            counter: None,
        });
        self.declared[at] = true;
        Some(())
    }

    /// Declares every name in the bracket at `open`: a list of parameters or a value taken apart.
    /// A default value or a key worked out at run time is unproven.
    fn declare_all(&mut self, open: usize, from: usize, to: usize) -> Option<()> {
        for at in open..=self.close[open] {
            self.declared[at] = true;
            let Some(name) = self.name(at) else {
                let plain = ["(", ")", "[", "]", "{", "}", ",", ":", "..."];
                let key = self.any(at, &["["]) && self.any(at.wrapping_sub(1), &["{", ","]) && {
                    self.inside[at].is_some_and(|outer| self.any(outer, &["{"]))
                };
                if key || !self.any(at, &plain) {
                    return None;
                }
                continue;
            };
            let in_object = self.inside[at].is_some_and(|outer| self.any(outer, &["{"]));
            let takes = in_object && !self.any(at - 1, &[":", "..."]);
            if takes && !words::is_property(name) {
                return None;
            }
            if !(takes && self.any(at + 1, &[":"])) {
                self.declare(at, from, to)?;
            }
        }
        Some(())
    }

    /// Reads the head of a function or an arrow at `at`.
    fn function_at(&mut self, at: usize) -> Option<()> {
        if self.any(at, &["=>"]) {
            let before = at.checked_sub(1)?;
            let block = self.any(at + 1, &["{"]);
            let to = if block {
                self.bodies.push(at + 1);
                self.close[at + 1]
            } else {
                self.expression_end(at + 1) - 1
            };
            if self.any(before, &[")"]) {
                let open = self.opener(before)?;
                return self.declare_all(open, open, to);
            }
            return self.declare(before, before, to);
        }
        if self.word(at, &["catch"]) && self.any(at + 1, &["("]) {
            let body = self.close[at + 1] + 1;
            return self.declare_all(at + 1, at + 1, *self.close.get(body)?);
        }
        if !self.word(at, &["function"]) {
            return Some(());
        }
        let named = self.name(at + 1).is_some();
        let open = at + 1 + usize::from(named);
        let body = self.close.get(open)?.checked_add(1)?;
        if !self.any(open, &["("]) || !self.any(body, &["{"]) {
            return None;
        }
        let to = self.close[body];
        self.bodies.push(body);
        self.declare_all(open, open, to)?;
        if !named {
            return Some(());
        }
        let start = at - usize::from(at > 0 && self.word(at - 1, &["async"]));
        let statement =
            start == 0 || self.any(start - 1, &["{", "}", ";"]) || self.new_statement(start);
        if !statement {
            return self.declare(at + 1, at, to);
        }
        let block = self.inside[at]?;
        self.declare(at + 1, block, self.close[block])
    }

    fn in_function(&self, at: usize) -> bool {
        let mut outer = self.inside[at];
        while let Some(open) = outer {
            if self.bodies.contains(&open) {
                return true;
            }
            outer = self.inside[open];
        }
        false
    }

    /// Reads the names a `const`, `let` or `var` at `at` declares.
    fn declaration_at(&mut self, at: usize) -> Option<()> {
        if self.word(at, &["function"]) && self.name(at + 1).is_some() {
            // A function's own name outside every function stays on the page.
            let own = self.own.iter().any(|own| own.from == at);
            return (own || self.in_function(at)).then_some(());
        }
        if !self.word(at, &["const", "let", "var"]) {
            return Some(());
        }
        // A name outside every bracket stays on the page, which only the agent's own app allows.
        // `var fetch` there keeps what the page already holds, so `var` is never allowed.
        let block = self.inside[at];
        if (block.is_none() && !self.acts) || (self.word(at, &["var"]) && !self.in_function(at)) {
            return None;
        }
        let end = block.map_or(self.tokens.len(), |block| self.close[block]);
        let mut to = end;
        if block.is_some_and(|block| self.any(block, &["("])) {
            // The head of a loop: the names last as long as its body.
            if !self.any(to + 1, &["{"]) {
                return None;
            }
            to = self.close[to + 1];
        }
        let mut next = at + 1;
        loop {
            if self.any(next, &["{", "["]) {
                self.declare_all(next, at, to)?;
            } else {
                self.declare(next, at, to)?;
                let number = matches!(self.tokens.get(next + 2)?.kind, Kind::Number)
                    && self.any(next + 1, &["="])
                    && self.any(next + 3, &[";", ","]);
                if number {
                    self.own.last_mut()?.counter = Some(next + 1);
                }
            }
            next = self.after(next);
            while next < end && !self.any(next, &[",", ";"]) {
                if self.new_statement(next) {
                    return Some(());
                }
                next = self.after(next);
            }
            if !self.any(next, &[","]) {
                return Some(());
            }
            next += 1;
        }
    }

    fn own(&self, at: usize) -> bool {
        self.name(at).is_some_and(|name| {
            self.own
                .iter()
                .any(|own| own.name == name && (own.from..=own.to).contains(&at))
        }) && !self.member(at)
    }

    /// Whether the name at `at` is a part of what stands before it.
    fn member(&self, at: usize) -> bool {
        at > 0 && self.any(at - 1, &[".", "?."])
    }

    fn check(&self, at: usize) -> Option<()> {
        if self.declared[at] {
            return Some(());
        }
        let before = at.wrapping_sub(1);
        let proven = match &self.tokens[at].kind {
            Kind::Text | Kind::Number | Kind::Pattern => true,
            Kind::Name(name) => self.name_reads(at, name),
            Kind::Keyword(word) => match *word {
                "new" => {
                    self.name(at + 1).is_some_and(|name| self.class(name))
                        && self.any(at + 2, &["("])
                }
                "for" => {
                    self.any(at + 1, &["("])
                        && (self.word(at + 2, &["const", "let", "var"]) || self.any(at + 2, &[";"]))
                }
                "of" => {
                    self.inside[at].is_some_and(|open| open > 0 && self.word(open - 1, &["for"]))
                }
                "async" => {
                    self.word(at + 1, &["function"]) || self.any(self.after_head(at + 1), &["=>"])
                }
                _ => true,
            },
            Kind::Op(op) => match *op {
                "++" | "--" => self.counts_own(at),
                "=" | "+=" | "-=" | "*=" | "/=" | "%=" | "&=" | "|=" | "^=" | "**=" | "<<="
                | ">>=" | ">>>=" | "&&=" | "||=" | "??=" => {
                    self.own(before)
                        || (self.acts && self.sets_field(before))
                        || (self.any(before, &["}", "]"])
                            && self.opener(before).is_some_and(|open| self.declared[open]))
                }
                "[" => {
                    let index =
                        at > 0 && (self.tokens[before].ends_value() || self.any(before, &["?."]));
                    !index || self.plain_index(at)
                }
                // `)` before `{` is a function in short form unless a statement or a function
                // stands before the bracket.
                "{" => {
                    !self.any(before, &[")"]) || self.bodies.contains(&at) || {
                        self.opener(before).is_some_and(|open| {
                            open > 0
                                && self.word(open - 1, &["if", "for", "while", "switch", "catch"])
                        })
                    }
                }
                _ => true,
            },
        };
        proven.then_some(())
    }

    /// The place after the parameters of an arrow that start at `at`.
    fn after_head(&self, at: usize) -> usize {
        if at < self.tokens.len() {
            self.after(at)
        } else {
            at
        }
    }

    fn name_reads(&self, at: usize, name: &str) -> bool {
        if self.member(at) {
            let owner = at.checked_sub(2).filter(|owner| !self.own(*owner));
            let object = owner.and_then(|owner| self.name(owner));
            // `location` and `document` are named as parts too, and then are what they are alone.
            if self.acts && object.is_some_and(|object| words::is_storage_call(object, name)) {
                return !self.member(at - 2) && self.any(at + 1, &["("]);
            }
            if let Some(parts) = object.and_then(words::object_parts) {
                let nested =
                    !self.member(at - 2) || matches!(object, Some("location" | "document"));
                if nested {
                    return parts.contains(&name) && self.whole_object(at, name);
                }
            }
            return words::is_property(name)
                || (self.acts && words::is_act(name))
                || (words::changes_list(name) && self.any(at + 1, &["("]));
        }
        if self.own(at) {
            return true;
        }
        let key = self.any(at + 1, &[":"])
            && self.any(at.wrapping_sub(1), &["{", ","])
            && self.inside[at].is_some_and(|open| self.any(open, &["{"]));
        if key {
            return name != "__proto__";
        }
        if self.word(at.wrapping_sub(1), &["new"]) {
            return self.class(name);
        }
        words::is_function(name)
            || (self.acts && name == "fetch" && self.asks_own_site(at))
            || (self.acts && words::is_storage(name) && self.any(at + 1, &["."]))
            || (words::object_parts(name).is_some() && self.any(at + 1, &[".", "?."]))
    }

    fn class(&self, name: &str) -> bool {
        words::is_class(name) || (self.acts && words::is_event(name))
    }

    /// `field.value = 'Blue'` and the like: what a person sets by hand. The value is fixed, so a
    /// form that posts to another site carries nothing the script read. Scrolling carries nothing.
    fn sets_field(&self, at: usize) -> bool {
        self.member(at)
            && self.name(at).is_some_and(|name| {
                words::is_field(name)
                    && (name.starts_with("scroll")
                        || (self.any(at + 1, &["="]) && is_fixed_value(self.tokens, at + 2)))
            })
    }

    /// `fetch('/api/items')`: one fixed path and no options. A page's base address or a redirect
    /// can still take the request to another site, so it may carry nothing.
    fn asks_own_site(&self, at: usize) -> bool {
        self.any(at + 1, &["("])
            && self.any(at + 3, &[")"])
            && (self.tokens.get(at + 2)).is_some_and(|text| text.own_path)
    }

    /// `document` and `location` may not be handed on as they are.
    fn whole_object(&self, at: usize, name: &str) -> bool {
        !matches!(name, "document" | "location") || self.any(at + 1, &[".", "?."])
    }

    /// `++` or `--` on one of the script's own variables.
    fn counts_own(&self, at: usize) -> bool {
        let same_line = !self.tokens[at].after_newline;
        if at > 0 && same_line && self.tokens[at - 1].ends_value() {
            return self.own(at - 1);
        }
        self.own(at + 1) && !self.any(at + 2, &[".", "?.", "[", "("])
    }

    /// `[0]`, `[list.length - 1]` or `[i]` for a loop counter. Any other index could be a name.
    fn plain_index(&self, open: usize) -> bool {
        let close = self.close[open];
        let number = |at: usize| matches!(self.tokens[at].kind, Kind::Number);
        if close == open + 2 {
            return number(open + 1) || self.is_counter(open + 1);
        }
        if close < open + 4 || !number(close - 1) || !self.any(close - 2, &["-"]) {
            return false;
        }
        (open + 1..close - 2).all(|at| {
            if (at - open) % 2 == 1 {
                self.name(at).is_some()
            } else {
                self.any(at, &[".", "?."])
            }
        })
    }

    /// Whether the name at `at` only ever holds a number: every variable of that name starts as
    /// one and is only counted up or down.
    fn is_counter(&self, at: usize) -> bool {
        let Some(name) = self.name(at).filter(|_| self.own(at)) else {
            return false;
        };
        let mut starts = Vec::new();
        for own in self.own.iter().filter(|own| own.name == name) {
            let Some(start) = own.counter else {
                return false;
            };
            starts.push(start);
        }
        (1..self.tokens.len()).all(|place| {
            let sets = matches!(self.tokens[place].kind, Kind::Op(op)
                if op.ends_with('=') && !matches!(op, "==" | "===" | "!=" | "!==" | "<=" | ">="));
            !sets || self.name(place - 1) != Some(name) || starts.contains(&place)
        })
    }
}

#[cfg(test)]
#[path = "browser_script_reads_tests.rs"]
mod tests;
