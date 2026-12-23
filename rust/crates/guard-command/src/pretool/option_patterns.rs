//! Unquoted words the shell may turn into an option that runs a program.
//!
//! `awk ?f payload.awk` runs `awk -f payload.awk` once a file named `-f`
//! exists, and `x=-f; awk $x payload.awk` runs it at once. `rg ?-pre sh` and
//! `fd {-x,rm}` reach the option that starts a command the same way. The
//! readers of these programs see the word before the shell changes it and
//! take it for the program text or the search pattern.
//!
//! Only a word whose first character is itself expanded can gain a leading
//! dash, so `'?f'`, `NR==?`, `src/*.ts` and `'$1'` are left alone. Double
//! quotes stop a pattern but not a variable: `x=-f; awk "$x" payload.awk`
//! runs the file too. A file operand such as `*.ts` after the search pattern is left to
//! the readers, which check each name it matches.

/// Options of `rg` whose value is a file pattern, often left unquoted.
const PATTERN_OPTIONS: &[&str] = &["-g", "--glob", "--iglob"];

#[path = "option_patterns_expansion.rs"]
mod expansion;

/// One word as typed, and where its first character that is not a quote sits.
struct Typed {
    text: String,
    first: usize,
    bare: bool,
    /// The first character stands in single quotes, where nothing expands.
    literal: bool,
}

impl Typed {
    fn rest(&self) -> &str {
        &self.text[self.first..]
    }

    /// Whether the word starts with a pattern or a brace list.
    fn starts_with_pattern(&self) -> bool {
        self.bare
            && (self.rest().starts_with(['*', '?', '['])
                || (self.rest().starts_with('{')
                    && (self.rest().contains(',') || self.rest().contains(".."))))
    }

    /// Whether the word is a set of punctuation, as in `awk -F [,:]`. File
    /// names it matches are one of these characters each, and none of them is
    /// a program `awk` runs, so a second match ends in a syntax error.
    fn is_punctuation_set(&self) -> bool {
        self.rest()
            .strip_prefix('[')
            .and_then(|set| set.strip_suffix(']'))
            .is_some_and(|set| !set.is_empty() && set.chars().all(|c| ",:|=%@".contains(c)))
    }

    /// The name of the variable the word starts with. `$'\t'` and `$"text"`
    /// are quoted text.
    fn starting_variable(&self) -> Option<&str> {
        let rest = self.rest().strip_prefix('$').filter(|_| !self.literal)?;
        let name = rest.strip_prefix('{').unwrap_or(rest);
        let end = name
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(name.len());
        (!self.bare || !rest.starts_with(['\'', '"'])).then_some(&name[..end])
    }
}

/// Whether the shell may hand `basename` an option where its reader sees
/// program text or a search pattern. `command` is the whole command line.
pub(super) fn may_become_an_option(
    basename: &str,
    command: &str,
    segment: &crate::CommandSegmentV1,
) -> bool {
    if !matches!(basename, "awk" | "rg" | "fd" | "git") {
        return false;
    }
    let words = typed_words(&segment.text);
    let start = words
        .iter()
        .position(|word| word.text.trim_matches(['\'', '"']).ends_with(basename))
        .map_or(0, |index| index + 1);
    let words = &words[start..];
    if basename == "awk" {
        awk_program_may_be_an_option(words, command)
    } else if basename == "git" {
        git_word_may_be_an_option(words, command)
    } else {
        search_word_may_be_an_option(words, basename == "fd", command)
    }
}

/// awk stops reading options at its program, so only the words up to it
/// matter.
fn awk_program_may_be_an_option(words: &[Typed], command: &str) -> bool {
    let mut words = words.iter();
    while let Some(word) = words.next() {
        if word.starts_with_pattern()
            || !word.literal && expansion::has_an_operator(word.rest())
            || word
                .starting_variable()
                .is_some_and(|name| word.bare || !shows_its_value(command, name))
        {
            return true;
        }
        match word.rest() {
            "-F" | "-v" => {
                if words
                    .next()
                    .is_some_and(|word| word.starts_with_pattern() && !word.is_punctuation_set())
                {
                    return true;
                }
            }
            option if option.starts_with('-') && option != "--" => {}
            "--" => return false,
            _ => return false,
        }
    }
    false
}

/// `git` starts a program or writes a file for options such as `git grep -O`
/// and `git log --output`, which it takes anywhere before `--`. Its readers
/// check a whole variable and a pattern, so only an option that an expansion
/// spells out is refused here.
fn git_word_may_be_an_option(words: &[Typed], command: &str) -> bool {
    words
        .iter()
        .take_while(|word| word.rest() != "--")
        .filter(|word| !word.literal)
        .map(Typed::rest)
        .filter(|rest| rest.starts_with('-') || expansion::has_an_operator(rest))
        .any(|rest| expansion::gives_an_option(rest, false, command))
}

/// `rg` and `fd` read options anywhere before `--`.
fn search_word_may_be_an_option(words: &[Typed], fd: bool, command: &str) -> bool {
    // `rg --files` lists files and takes no search pattern, so every operand
    // is a file its reader checks.
    let mut pattern_seen = !fd && words.iter().any(|word| word.rest() == "--files");
    let mut previous = "";
    // `rg -e WORD` reads the word as a pattern whatever it says, unless
    // an option such as `-r` ahead of `-e` took `-e` as its value.
    let mut pattern_value = false;
    for word in words {
        let rest = word.rest();
        let value = pattern_value;
        pattern_value = !fd
            && !previous.starts_with('-')
            && matches!(rest, "-e" | "--regexp" | "-g" | "--glob" | "--iglob");
        if rest == "--" && !value {
            return false;
        }
        if word.starts_with_pattern() {
            // `fd -g *.ts` and `rg -g *.ts` are ordinary. No option of `fd`
            // that runs a command takes a value attached with a dot, and the
            // value of `-g` is never read as an option.
            let ordinary = if pattern_seen {
                !rest[1..].starts_with(['-', '?']) && !rest.starts_with('{')
            } else {
                takes_a_pattern(previous, fd) || (fd && rest.contains('.'))
            };
            if !ordinary {
                return true;
            }
        } else if !word.literal && !value && expansion::gives_an_option(rest, fd, command) {
            return true;
        }
        pattern_seen |= !rest.starts_with('-') && !takes_a_pattern(previous, fd);
        previous = rest;
    }
    false
}

/// Whether the word after `option` is its file pattern. `rg` also joins flags
/// that take no value ahead of it, as `-ng` joins `-n` and `-g`.
fn takes_a_pattern(option: &str, fd: bool) -> bool {
    let joined = || {
        option
            .strip_prefix('-')
            .and_then(|letters| letters.strip_suffix('g'))
            .is_some_and(|flags| {
                flags
                    .chars()
                    .all(|flag| "FHILNPSUachilnopqsuvwxz0".contains(flag))
            })
    };
    PATTERN_OPTIONS.contains(&option) || (!fd && joined())
}

/// Whether the command itself gives `name` a value that starts with a dash. The
/// items of a `for` loop are read in place of its variable before this runs.
fn set_to_an_option(command: &str, name: &str) -> bool {
    command.match_indices(name).any(|(at, _)| {
        let starts = !command[..at]
            .ends_with(|c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '$' | '{'));
        let after = &command[at + name.len()..];
        starts
            && after.strip_prefix('=').is_some_and(|value| {
                value
                    .trim_start_matches(['\'', '"', '\\', '$'])
                    .starts_with('-')
            })
    })
}

/// Whether every place `command` names the variable gives it a value the text
/// shows and that does not start with a dash, as `p='{print $1}'` does. `read
/// p`, `printf -vp`, `for p in` and `p+=` leave the value unknown. Text joined
/// to a dot or a slash, as in `p.txt` or `src/p`, is part of a file name, which
/// sets no variable, and so is the option `-p`.
fn shows_its_value(command: &str, name: &str) -> bool {
    let mut shown = false;
    for (at, _) in command.match_indices(name) {
        let (before, after) = (&command[..at], &command[at + name.len()..]);
        if after.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
            continue;
        }
        let word = before.trim_end_matches(|c: char| c.is_ascii_alphanumeric() || c == '_');
        if word.len() < before.len() && word.ends_with('-') {
            return false;
        }
        if word.len() < before.len()
            || before.ends_with(['$', '.', '/', '-'])
            || before.ends_with("${")
            || after.starts_with(['.', '/'])
        {
            continue;
        }
        let Some(value) = after.strip_prefix('=') else {
            return false;
        };
        let value = value.trim_start_matches(['\'', '"']);
        if value.is_empty() || value.starts_with(['-', '$', '`', '\\', ' ', ';', '\n']) {
            return false;
        }
        shown = true;
    }
    shown
}

/// The words of `text` as typed, quotes included.
fn typed_words(text: &str) -> Vec<Typed> {
    let mut words: Vec<Typed> = Vec::new();
    let mut open = false;
    let mut quote = None;
    let mut found = false;
    let mut characters = text.chars();
    while let Some(character) = characters.next() {
        if quote.is_none() && character.is_whitespace() {
            open = false;
            continue;
        }
        if !open {
            open = true;
            found = false;
            words.push(Typed {
                text: String::new(),
                first: 0,
                bare: false,
                literal: false,
            });
        }
        let Some(word) = words.last_mut() else {
            continue;
        };
        let opens_or_closes = match quote {
            Some(mark) => character == mark,
            None => matches!(character, '\'' | '"'),
        };
        if opens_or_closes {
            quote = if quote.is_some() {
                None
            } else {
                Some(character)
            };
        } else if !found {
            found = true;
            word.first = word.text.len();
            word.bare = quote.is_none();
            word.literal = quote == Some('\'');
        }
        word.text.push(character);
        if character == '\\' && quote != Some('\'') {
            word.text.extend(characters.next());
        }
    }
    words
}

#[cfg(test)]
#[path = "option_patterns_tests.rs"]
mod tests;
