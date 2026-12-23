//! What each part of a command reads on its standard input, as far as the
//! text shows it: a file it is redirected from, the lines of a file another
//! part prints, or words the command spells. `xargs` turns that input into
//! operands, so the walk has to know it before the command runs.

#[path = "workspace_contained_entry_reach_prints.rs"]
mod prints;
use super::parts::{unredirected, Part};
use super::{assignment, launch, KEYWORDS};
use crate::pretool::workspace_contained::started::names::plain_name;
use prints::{literal, printed, shows_contents};
use std::path::{Path, PathBuf};

/// The input of one part.
#[derive(Clone, Default)]
pub(super) enum Input {
    /// None, or what a program finds once it runs.
    #[default]
    Unseen,
    /// These, one after the other.
    Known(Vec<Source>),
    /// Something the text shows is there, but not what it holds.
    Unread,
}

#[derive(Clone)]
pub(super) enum Source {
    /// A file, named from one of these folders.
    File(String, Vec<PathBuf>),
    Text(String),
}

/// Words that close a compound command. A redirection after one feeds
/// everything inside it.
const CLOSERS: [&str; 5] = ["}", "done", "esac", "exec", "fi"];

/// The redirections and pipes of a command text.
pub(super) struct Flow {
    /// The file each part reads. `Some(None)` cannot be told from the text.
    reads: Vec<Option<Option<String>>>,
    piped: Vec<bool>,
    /// Whether a pipe hands on what a whole group printed.
    after_group: Vec<bool>,
    changes: Vec<bool>,
    /// A group is fed as a whole, or a function is called with some input.
    shared: bool,
    /// A part may run again, or at the same time as another.
    again: bool,
}

impl Flow {
    pub(super) fn read(text: &str, parts: &[Part], defines_function: bool) -> Self {
        let chars: Vec<char> = text.chars().collect();
        let plain: Vec<char> = unredirected(text).chars().collect();
        let (signs, closed) = signs(&chars);
        let between =
            |from: usize, to: usize| -> &[char] { plain.get(from..to.max(from)).unwrap_or(&[]) };
        let mut flow = Self {
            reads: vec![None; parts.len()],
            piped: Vec::new(),
            after_group: Vec::new(),
            changes: parts.iter().map(|part| !only_reads(&part.words)).collect(),
            shared: defines_function,
            again: defines_function,
        };
        let closes = |part: &Part| {
            program(&part.words)
                .first()
                .is_some_and(|word| CLOSERS.contains(word))
        };
        let opens = |gap: &[char], part: &Part| {
            gap.contains(&'(')
                || part.words.first().is_some_and(|word| {
                    word.starts_with('(')
                        || KEYWORDS.contains(&word.as_str())
                        || matches!(word.as_str(), "case" | "for" | "select")
                })
        };
        for (index, part) in parts.iter().enumerate() {
            let before = index.checked_sub(1).map(|before| &parts[before]);
            let gap: String = between(before.map_or(0, |before| before.end), part.start)
                .iter()
                .filter(|c| !matches!(c, '(' | ')'))
                .collect();
            let group = before.is_some_and(|before| {
                closes(before)
                    || closed
                        .iter()
                        .any(|at| (before.start..part.start).contains(at))
            });
            let piped = matches!(gap.trim(), "|" | "|&");
            // Every command of a group shares what is piped into it.
            let holds = |part: &Part| {
                program(&part.words)
                    .first()
                    .is_some_and(|word| shows_contents(&plain_name(word)))
            };
            let start = before.map_or(0, |before| before.end);
            flow.shared |= piped
                && opens(between(start, part.start), part)
                && parts[..index].iter().any(holds);
            flow.piped.push(piped);
            flow.after_group.push(group);
            flow.again |= gap.trim() == "&"
                || part
                    .words
                    .iter()
                    .any(|word| matches!(word.as_str(), "for" | "until" | "while"));
        }
        for sign in signs {
            let mut owner = parts
                .iter()
                .rposition(|part| part.start <= sign.at)
                .unwrap_or_default();
            let mut group = false;
            if let Some(part) = parts.get(owner) {
                group = part.start > sign.at
                    || closes(part)
                    || closed.iter().any(|at| (part.start..sign.at).contains(at));
                if between(part.end, sign.at)
                    .iter()
                    .any(|c| matches!(c, ';' | '|' | '&' | '\n'))
                {
                    owner += 1;
                    group |= owner == parts.len();
                }
            }
            if sign.writes {
                if let Some(changes) = flow.changes.get_mut(owner) {
                    *changes = true;
                }
            }
            if !sign.reads {
                continue;
            }
            flow.shared |= group;
            if let Some(read) = flow.reads.get_mut(owner) {
                *read = Some(sign.file.filter(|_| read.is_none()));
            }
        }
        flow
    }

    /// What part `index` reads, run from one of `from`. `outer` is the input
    /// of the shell that runs these parts and `printed` what the part before
    /// this one prints.
    pub(super) fn input(
        &self,
        index: usize,
        from: &[PathBuf],
        outer: &Input,
        printed: Input,
    ) -> Input {
        let piped = self.piped.get(index) == Some(&true);
        if let Some(Some(read)) = self.reads.get(index) {
            let Some(file) = read else {
                return Input::Unread;
            };
            let file = Source::File(file.clone(), from.to_vec());
            // `zsh` reads the pipe and the file one after the other. Other
            // shells read the file alone.
            return match printed {
                Input::Known(mut sources) if piped => {
                    sources.push(file);
                    Input::Known(sources)
                }
                Input::Unread if piped => Input::Unread,
                _ => Input::Known(vec![file]),
            };
        }
        if piped {
            return printed;
        }
        if self.shared {
            Input::Unread
        } else {
            outer.clone()
        }
    }

    /// Whether part `index` has a pipe and a redirection to read from.
    pub(super) fn twice(&self, index: usize) -> bool {
        self.piped.get(index) == Some(&true)
            && (self.shared || self.reads.get(index).is_some_and(Option::is_some))
    }

    /// What part `index` hands to a pipe after it, given what it reads.
    pub(super) fn printed(
        &self,
        index: usize,
        parts: &[Part],
        input: &Input,
        from: &[PathBuf],
    ) -> Input {
        if self.after_group.get(index + 1) != Some(&true) {
            return printed(&program(&parts[index].words), input, from);
        }
        // The group prints what each of its parts prints.
        let shows = |part: &Part| {
            program(&part.words)
                .first()
                .is_some_and(|word| shows_contents(&plain_name(word)))
        };
        if self.reads.iter().take(index + 1).any(Option::is_some)
            || !matches!(input, Input::Unseen)
            || parts[..=index].iter().any(shows)
        {
            Input::Unread
        } else {
            Input::Unseen
        }
    }

    /// Whether part `index` may change a file.
    pub(super) fn changes(&self, index: usize) -> bool {
        self.changes.get(index) != Some(&false)
    }
}

/// What the walk knows of the input at the part it is reading.
#[derive(Default)]
pub(super) struct Fed {
    pub(super) input: Input,
    /// A file may have changed since the decision.
    pub(super) changed: bool,
    /// Some part of the command may change a file.
    pub(super) changes: bool,
    /// The whole command.
    pub(super) text: String,
}

impl Fed {
    /// Start on the commands of `text`, inside those read so far. What was
    /// known before is handed back.
    pub(super) fn enter(&mut self, flow: &Flow, text: &str) -> Self {
        let inner = Self {
            input: Input::Unseen,
            changed: self.changed || flow.again && flow.changes.contains(&true),
            changes: self.changes || flow.changes.contains(&true),
            text: if self.text.is_empty() {
                text.to_owned()
            } else {
                self.text.clone()
            },
        };
        std::mem::replace(self, inner)
    }
}

struct Sign {
    at: usize,
    reads: bool,
    writes: bool,
    /// The file it names, when that is a plain name.
    file: Option<String>,
}

/// Each unquoted redirection of `chars`, and where each unquoted `)` is.
fn signs(chars: &[char]) -> (Vec<Sign>, Vec<usize>) {
    let (mut signs, mut closed) = (Vec::new(), Vec::new());
    let (mut quote, mut escaped, mut at) = (None, false, 0);
    while let Some(&c) = chars.get(at) {
        if escaped {
            escaped = false;
        } else if c == '\\' && quote != Some('\'') {
            escaped = true;
        } else if let Some(open) = quote {
            if c == open {
                quote = None;
            }
        } else if c == '\'' || c == '"' {
            quote = Some(c);
        } else if c == ')' {
            closed.push(at);
        } else if c == '<' || c == '>' {
            let (sign, end) = sign(chars, at);
            signs.extend(sign);
            at = end;
            continue;
        }
        at += 1;
    }
    (signs, closed)
}

/// The redirection at `at`, unless it is for a descriptor the program does not
/// read, and where its sign ends.
fn sign(chars: &[char], at: usize) -> (Option<Sign>, usize) {
    let length = chars[at..]
        .iter()
        .take_while(|c| matches!(c, '<' | '>'))
        .count();
    let end = at + length;
    let spelled: String = chars[at..end].iter().collect();
    let next = chars.get(end).copied();
    let digits = chars[..at]
        .iter()
        .rev()
        .take_while(|c| c.is_ascii_digit())
        .count();
    let apart = at == digits || chars[at - digits - 1].is_whitespace();
    let number: String = chars[at - digits..at].iter().collect();
    let other = apart && !number.trim_start_matches('0').is_empty();
    let sign = |reads, writes, file| {
        (reads || writes).then_some(Sign {
            at,
            reads,
            writes,
            file,
        })
    };
    let found = match (spelled.as_str(), next) {
        ("<", Some('&' | '(')) => sign(true, false, None),
        ("<", _) => sign(!other, false, target(chars, end)),
        (">" | ">>", Some('&'))
            if chars
                .get(end + 1)
                .is_some_and(|c| c.is_ascii_digit() || *c == '-') =>
        {
            None
        }
        (">" | ">>", _) => {
            let from = end + usize::from(matches!(next, Some('&' | '|')));
            let nowhere = target(chars, from).is_some_and(|file| file == "/dev/null");
            sign(false, !nowhere, None)
        }
        // A here-document, a here-string or a file opened both ways.
        _ => sign(true, spelled.contains('>'), None),
    };
    (found, end)
}

/// The word at `from`, when the shell reads it as it is written.
fn target(chars: &[char], from: usize) -> Option<String> {
    let mut word = String::new();
    let mut quote = None;
    let rest = chars.iter().skip(from).skip_while(|c| " \t".contains(**c));
    for &c in rest {
        match quote {
            Some(open) if c == open => quote = None,
            None if c == '\'' || c == '"' => quote = Some(c),
            None if c.is_whitespace() || ";|&()<>".contains(c) => break,
            _ => word.push(c),
        }
    }
    (quote.is_none() && !word.is_empty() && literal(&word)).then_some(word)
}

/// The program `words` runs and its arguments.
pub(super) fn program(words: &[String]) -> Vec<&str> {
    let words: Vec<&str> = words
        .iter()
        .map(String::as_str)
        .skip_while(|word| {
            KEYWORDS.contains(word) || assignment(word) || word.chars().all(|c| c == '(')
        })
        .collect();
    launch::without_redirections(&words)
}

/// Whether `words` leaves every file as it was, apart from its redirections.
fn only_reads(words: &[String]) -> bool {
    let words = program(words);
    let Some((first, rest)) = words.split_first() else {
        return true;
    };
    let clusters_hold = |letter: char| {
        rest.iter()
            .any(|word| word.starts_with('-') && word.contains(letter))
    };
    match plain_name(first).as_str() {
        ":" | "[" | "[[" | "basename" | "break" | "cat" | "cd" | "continue" | "cut" | "date"
        | "dirname" | "done" | "du" | "echo" | "egrep" | "esac" | "false" | "fgrep" | "fi"
        | "file" | "for" | "grep" | "head" | "ls" | "mkdir" | "nl" | "popd" | "printf"
        | "pushd" | "pwd" | "sleep" | "stat" | "tac" | "tail" | "test" | "tr" | "true" | "wait"
        | "wc" | "}" => true,
        "rg" => !rest
            .iter()
            .any(|word| word.starts_with("--pre") || word.starts_with("--hostname-bin")),
        "sort" => !clusters_hold('o'),
        "uniq" => rest.iter().filter(|word| !word.starts_with('-')).count() < 2,
        "find" => !rest.iter().any(|word| {
            ["-exec", "-ok", "-delete", "-fprint", "-fls"]
                .iter()
                .any(|action| word.starts_with(action))
        }),
        "xargs" => launch::starts_a_reader(rest),
        _ => false,
    }
}

/// Whether nothing is at `path`, not even a link.
pub(super) fn nothing_at(path: &Path) -> bool {
    path.symlink_metadata()
        .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
}
