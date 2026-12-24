//! Whether a command holds a loop that asks again and again without a pause.
//!
//! A `while` or `until` whose passes neither wait nor bring its end closer
//! runs as fast as the machine lets it, and the sandbox does not stop that.
//! Guard asks about such a loop with the sandbox off, so it asks with it on.
//!
//! A pass pauses when every way through it that stays in the loop meets a
//! `sleep`. A pause on the way out, or on one side of an `if`, is not one.
//! A step counts like a pause: the pass reads its next line, or changes a
//! name that its own question or its way out reads. What cannot be followed
//! counts as a loop that spins.

use super::lexer::{commands, Command, Join, HIDDEN};
use super::{is_assignment, program_name, program_words, SHELLS};

#[path = "workspace_contained_entry_unread_steps.rs"]
mod steps;

const RESERVED: [&str; 18] = [
    "!", "{", "}", "case", "coproc", "do", "done", "elif", "else", "esac", "fi", "for", "if",
    "select", "then", "time", "until", "while",
];
/// Programs that hold a pass until time goes by or a file changes.
const PAUSES: [&str; 4] = ["fswatch", "inotifywait", "sleep", "usleep"];

pub(in crate::pretool) fn spins(text: &str) -> bool {
    if !["while", "until", "for"]
        .iter()
        .any(|word| text.contains(word))
    {
        return false;
    }
    let Some(commands) = commands(text, 0) else {
        return true;
    };
    // What a substitution runs is listed before the command that holds it, so
    // it is followed apart from the commands around it.
    [false, true].into_iter().any(|substituted| {
        let mut reader = Reader {
            tokens: tokens(&commands, substituted),
            at: 0,
            subshells: 0,
            piped: false,
            asked_of: Vec::new(),
            again: false,
            spins: false,
        };
        while reader.at < reader.tokens.len() {
            reader.list(Some(false), &[]);
            reader.at += 1;
        }
        reader.spins
    }) || commands
        .iter()
        .filter(|command| {
            program_words(&command.words)
                .ok()
                .and_then(<[String]>::first)
                .is_some_and(|word| SHELLS.contains(&program_name(word).as_str()))
        })
        .flat_map(|command| &command.heredocs)
        .any(|(body, _)| spins(body))
}

#[derive(Clone, Copy)]
enum Token<'a> {
    /// A reserved word, and how many subshells it stands in.
    Word(&'static str, usize),
    /// A command, and where its words start past the reserved ones.
    Simple(&'a Command, usize),
    Join(Join),
    /// `;;`
    Arm,
}

fn tokens(commands: &[Command], substituted: bool) -> Vec<Token<'_>> {
    let mut tokens = Vec::new();
    for command in commands {
        if command.substituted != substituted {
            continue;
        }
        let mut from = 0;
        while let Some(word) = command
            .raw
            .get(from)
            .and_then(|raw| RESERVED.iter().find(|word| *word == raw))
        {
            tokens.push(Token::Word(word, command.subshells));
            from += 1;
            if matches!(*word, "case" | "for" | "select") {
                break;
            }
        }
        if from < command.words.len() || command.arithmetic.is_some() {
            tokens.push(Token::Simple(command, from));
        }
        tokens.push(if command.ends_arm {
            Token::Arm
        } else {
            Token::Join(command.join)
        });
    }
    tokens
}

/// Whether the pass has paused or stepped where the reader stands; `None`
/// once it has left the loop or started again, so that nothing after it runs.
type Paused = Option<bool>;

/// Both of two ways through: it paused only when each of them did.
fn either(left: Paused, right: Paused) -> Paused {
    match (left, right) {
        (Some(left), Some(right)) => Some(left && right),
        (one, other) => one.or(other),
    }
}

struct Reader<'a> {
    tokens: Vec<Token<'a>>,
    at: usize,
    /// How many subshells the loop being read stands in. What a deeper one
    /// does neither leaves the loop nor steps it.
    subshells: usize,
    /// Whether a pipe feeds the command, which then has a shell of its own.
    piped: bool,
    /// The names the loop's question and its ways out read.
    asked_of: Vec<String>,
    /// A `continue` was met before any pause.
    again: bool,
    spins: bool,
}

impl<'a> Reader<'a> {
    fn peek(&self) -> Option<Token<'a>> {
        self.tokens.get(self.at).copied()
    }

    fn word(&self) -> Option<&'static str> {
        match self.peek()? {
            Token::Word(word, _) => Some(word),
            Token::Arm => Some(";;"),
            _ => None,
        }
    }

    /// The commands up to one of `ends`, which is left to the caller.
    fn list(&mut self, paused: Paused, ends: &[&str]) -> Paused {
        let (passed, failed) = self.question(paused, ends);
        either(passed, failed)
    }

    /// The same, read for each outcome of the last of them.
    fn question(&mut self, paused: Paused, ends: &[&str]) -> (Paused, Paused) {
        let mut after = (paused, paused);
        while self.at < self.tokens.len() && !self.word().is_some_and(|word| ends.contains(&word)) {
            let start = self.at;
            // An empty command changes nothing, the outcome included.
            if matches!(self.peek(), Some(Token::Join(_))) {
                self.at += 1;
                continue;
            }
            after = self.chain(either(after.0, after.1));
            if self.at == start {
                self.at += 1;
            }
        }
        after
    }

    /// Commands joined by `&&` and `||`, read for each outcome.
    fn chain(&mut self, paused: Paused) -> (Paused, Paused) {
        let (mut passed, mut failed) = self.pipeline(paused);
        loop {
            match self.peek() {
                Some(Token::Join(Join::And)) => {
                    self.next_line();
                    let (yes, no) = self.pipeline(passed);
                    passed = yes;
                    failed = either(failed, no);
                }
                Some(Token::Join(Join::Or)) => {
                    self.next_line();
                    let (yes, no) = self.pipeline(failed);
                    failed = no;
                    passed = either(passed, yes);
                }
                Some(Token::Join(_)) => {
                    self.at += 1;
                    break;
                }
                _ => break,
            }
        }
        (passed, failed)
    }

    /// Past an operator and the line breaks that may follow it.
    fn next_line(&mut self) {
        self.at += 1;
        while matches!(self.peek(), Some(Token::Join(Join::Then))) {
            self.at += 1;
        }
    }

    /// The pass after a pipeline that succeeded, and after one that failed.
    fn pipeline(&mut self, paused: Paused) -> (Paused, Paused) {
        let first = self.command(paused);
        if !matches!(self.peek(), Some(Token::Join(Join::Pipe))) {
            return first;
        }
        // Each stage runs in a shell of its own, so none leaves the loop.
        let mut waits = either(first.0, first.1) == Some(true);
        let outer = std::mem::replace(&mut self.piped, true);
        while matches!(self.peek(), Some(Token::Join(Join::Pipe))) {
            self.next_line();
            let (passed, failed) = self.command(paused);
            waits |= either(passed, failed) == Some(true);
        }
        self.piped = outer;
        let after = paused.map(|paused| paused || waits);
        (after, after)
    }

    fn command(&mut self, paused: Paused) -> (Paused, Paused) {
        let word = match self.peek() {
            Some(Token::Simple(command, from)) => {
                self.at += 1;
                return self.simple(command, from, paused);
            }
            Some(Token::Word(word, _)) => word,
            _ => return (paused, paused),
        };
        let start = self.at;
        self.at += 1;
        let after = match word {
            "!" => {
                let (passed, failed) = self.command(paused);
                return (failed, passed);
            }
            "time" | "coproc" => return self.command(paused),
            "if" => self.branches(paused),
            "{" => {
                let after = self.list(paused, &["}"]);
                self.at += 1;
                after
            }
            "case" => self.arms(paused),
            "while" | "until" => {
                self.repeated(start);
                paused
            }
            "for" | "select" => {
                self.counted(start);
                paused
            }
            _ => paused,
        };
        (after, after)
    }

    fn simple(&mut self, command: &Command, from: usize, paused: Paused) -> (Paused, Paused) {
        if command.subshells != self.subshells {
            return (paused, paused);
        }
        let stepped = paused.map(|_| true);
        if !self.piped && steps::changed(command, from, &self.asked_of) {
            return (stepped, stepped);
        }
        let words = &command.words[from.min(command.words.len())..];
        let words = program_words(words).unwrap_or_default();
        let Some((program, arguments)) = words.split_first() else {
            return (paused, paused);
        };
        let after = match program.as_str() {
            "break" | "exit" | "return" => None,
            "continue" => {
                self.again |=
                    paused == Some(false) || arguments.first().is_some_and(|word| word != "1");
                None
            }
            _ if PAUSES.contains(&program_name(program).as_str()) => {
                // A watcher waits for a change; `sleep 0` does not wait.
                let waits = !program_name(program).ends_with("sleep")
                    || arguments.iter().any(|word| {
                        word.contains(HIDDEN) || word.contains(|c: char| ('1'..='9').contains(&c))
                    });
                paused.map(|paused| paused || waits)
            }
            // Nothing is left to read once one of these fails.
            "getopts" | "mapfile" | "read" | "readarray"
                if !self.piped
                    && command.inputs.is_empty()
                    && command.heredocs.is_empty()
                    && command.here_string.is_none() =>
            {
                return (stepped, paused);
            }
            "true" | ":" | "echo" | "printf" => return (paused, None),
            "false" => return (None, paused),
            _ => paused,
        };
        (after, after)
    }

    /// What follows `if`, through its `fi`.
    fn branches(&mut self, paused: Paused) -> Paused {
        let mut after = None;
        let mut asked = paused;
        loop {
            let (passed, failed) = self.question(asked, &["then", "fi"]);
            asked = failed;
            self.at += usize::from(self.word() == Some("then"));
            after = either(after, self.list(passed, &["elif", "else", "fi"]));
            let word = self.word();
            self.at += 1;
            match word {
                Some("elif") => {}
                Some("else") => {
                    after = either(after, self.list(asked, &["fi"]));
                    self.at += 1;
                    return after;
                }
                // Without an `else`, the pass may take no branch.
                _ => return either(after, asked),
            }
        }
    }

    /// What follows `case`, through its `esac`.
    fn arms(&mut self, paused: Paused) -> Paused {
        // The first pattern may stand on the line of the word it is asked of.
        let mut pattern = match self.peek() {
            Some(Token::Simple(command, from)) => {
                self.at += 1;
                command.raw.get(from + 2..).unwrap_or_default().to_vec()
            }
            _ => Vec::new(),
        };
        let (mut after, mut every) = (None, false);
        while !matches!(self.word(), None | Some("esac")) || self.simple_or_join() {
            if self.at >= self.tokens.len() {
                break;
            }
            loop {
                match self.peek() {
                    Some(Token::Join(Join::Pipe)) => {}
                    Some(Token::Join(_)) if pattern.is_empty() => {}
                    Some(Token::Simple(command, _)) if !self.closed_pattern(&pattern) => {
                        pattern.extend(command.raw.iter().cloned());
                    }
                    _ => break,
                }
                self.at += 1;
            }
            every |= pattern.iter().any(|word| word == "*");
            pattern.clear();
            after = either(after, self.list(paused, &[";;", "esac"]));
            self.at += usize::from(self.word() == Some(";;"));
            while matches!(self.peek(), Some(Token::Join(_))) {
                self.at += 1;
            }
        }
        self.at += 1;
        if every {
            after
        } else {
            either(after, paused)
        }
    }

    fn simple_or_join(&self) -> bool {
        matches!(self.peek(), Some(Token::Simple(..) | Token::Join(_)))
    }

    /// Whether the pattern read so far is whole: the `)` after it is read as
    /// the end of a command, and a `|` as a pipe to its next choice.
    fn closed_pattern(&self, pattern: &[String]) -> bool {
        !pattern.is_empty()
            && !matches!(
                self.at.checked_sub(1).and_then(|at| self.tokens.get(at)),
                Some(Token::Join(Join::Pipe))
            )
    }

    /// The loop whose `while` or `until` is at `start`.
    fn repeated(&mut self, start: usize) {
        let outer = self.enter(start);
        let (passed, failed) = self.question(Some(false), &["do", "done"]);
        let until = matches!(self.tokens[start], Token::Word("until", _));
        self.at += usize::from(self.word() == Some("do"));
        let end = self.list(if until { failed } else { passed }, &["done"]);
        self.spins |= end == Some(false) || self.again;
        self.leave(outer);
    }

    /// The loop whose `for` or `select` is at `start`: only one that counts
    /// by arithmetic can go on for ever.
    fn counted(&mut self, start: usize) {
        let outer = self.enter(start);
        let header = match self.peek() {
            Some(Token::Simple(command, _)) => command.arithmetic.clone(),
            _ => None,
        };
        self.at += 1;
        self.list(Some(false), &["do", "{"]);
        let closing = if self.word() == Some("{") {
            "}"
        } else {
            "done"
        };
        self.at += 1;
        let end = self.list(Some(false), &[closing]);
        self.spins |= header.is_some_and(|text| {
            !steps::counts(&text, &self.asked_of) && (end == Some(false) || self.again)
        });
        self.leave(outer);
    }

    /// Reads the loop at `start` for itself, and gives back what was known of
    /// the one around it.
    fn enter(&mut self, start: usize) -> Outer {
        let subshells = match self.tokens[start] {
            Token::Word(_, subshells) => subshells,
            _ => self.subshells,
        };
        let asked_of = steps::asked_of(&self.tokens[start..]);
        Outer {
            subshells: std::mem::replace(&mut self.subshells, subshells),
            piped: std::mem::take(&mut self.piped),
            asked_of: std::mem::replace(&mut self.asked_of, asked_of),
            again: std::mem::take(&mut self.again),
        }
    }

    /// Past the word that closes the loop.
    fn leave(&mut self, outer: Outer) {
        self.at += 1;
        self.subshells = outer.subshells;
        self.piped = outer.piped;
        self.asked_of = outer.asked_of;
        self.again = outer.again;
    }
}

struct Outer {
    subshells: usize,
    piped: bool,
    asked_of: Vec<String>,
    again: bool,
}

#[cfg(test)]
#[path = "workspace_contained_entry_unread_spins_tests.rs"]
mod tests;
