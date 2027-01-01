//! A script or program below the home folder, spelled in full.
//!
//! `python3 ~/.agents/skills/notes/scripts/check.py` and the same command with
//! the path written out are one command. The sandbox gives a run its own empty
//! HOME, so a shell in there would look for `~` in the wrong place, and only
//! the full spelling can run in it. The hook judges that spelling and the
//! launch runs it: one more step of the projection both already share.
//!
//! The rewrite says nothing about the script. Which files a run may start, and
//! what they may hold, is decided about the full path as if it had been typed.

use super::nested_spelling::plain;
use super::script_content::{first_operand, NODE_VALUE_OPTIONS, PYTHON_VALUE_OPTIONS};
use super::simple_commands::{commands_and_redirects, feeds_no_program, Redirect, Simple, Word};

/// Interpreters whose first operand is the script they run.
const SHELLS: &[&str] = &["bash", "dash", "ksh", "node", "nodejs", "sh", "zsh"];

/// Commands that can change HOME, or run text this reader has not seen.
const UNSETTLED: &[&str] = &[".", "builtin", "command", "eval", "let", "source", "trap"];

/// Commands that set the names their operands spell.
const SETTERS: &[&str] = &[
    "declare",
    "export",
    "getopts",
    "local",
    "mapfile",
    "read",
    "readarray",
    "readonly",
    "typeset",
    "unset",
];

/// The setters among them that may give a name attributes.
const DECLARERS: &[&str] = &["declare", "export", "local", "readonly", "typeset"];

/// Names whose value a shell works out as arithmetic when it is set.
const NUMBERS: &[&str] = &[
    "BASHPID",
    "COLUMNS",
    "EPOCHSECONDS",
    "EUID",
    "HISTCMD",
    "HISTSIZE",
    "LINENO",
    "LINES",
    "OPTIND",
    "PPID",
    "RANDOM",
    "SECONDS",
    "SRANDOM",
    "UID",
];

/// `command` with every home path in it written out, when it runs a script or
/// a program below `home`. `None` when it runs none, and when any part of the
/// text could read HOME differently or cannot be written out as a plain word.
pub(in crate::pretool) fn in_full(command: &str, home: &str) -> Option<String> {
    if !cfg!(unix) || !home.starts_with('/') || !home.chars().all(plain) || !reads_home(command) {
        return None;
    }
    // `HO"ME"` is the same name, out of this reader's sight.
    if spelled(command, "HOME") != command.matches("HOME").count() {
        return None;
    }
    let (commands, redirects) = commands_and_redirects(command)?;
    // A command inside a here-string that feeds no program of its own would go
    // unseen below, and arithmetic may hold an assignment spelled in a value.
    if feeds_no_program(command) || works_out_a_number(command) {
        return None;
    }
    if commands.iter().any(|simple| unsettled(simple, command))
        || !commands
            .iter()
            .any(|simple| runs_from_home(simple, command, home))
        || commands.iter().any(|simple| {
            names_home(simple, command, home) && inside_a_word(simple, &commands, &redirects)
        })
    {
        return None;
    }
    let mut found: Vec<&Word> = commands
        .iter()
        .flat_map(|simple| simple.words.iter())
        .chain(redirects.iter().map(|redirect| &redirect.target))
        .filter(|word| below_home(&command[word.start..word.end]).is_some())
        .collect();
    found.sort_by_key(|word| word.start);
    found.dedup_by_key(|word| word.start);
    // Another field separator could split what an unquoted `$HOME` becomes.
    let splits = spelled(command, "IFS") > 0;
    if splits
        && found
            .iter()
            .any(|word| command[word.start..].starts_with('$'))
    {
        return None;
    }
    // A home path left over would name a folder of the sandbox's own.
    if found.is_empty() || left_over(command, &commands, &found) {
        return None;
    }
    let mut full = String::with_capacity(command.len() + found.len() * home.len());
    let mut at = 0;
    for word in found {
        full.push_str(command.get(at..word.start)?);
        full.push_str(home.trim_end_matches('/'));
        full.push('/');
        full.push_str(below_home(&command[word.start..word.end])?);
        at = word.end;
    }
    full.push_str(&command[at..]);
    Some(full)
}

/// How often `text` holds `name` once quotes and escapes are gone, as the
/// shell reads `HO"ME"` and `HO\ME`.
fn spelled(text: &str, name: &str) -> usize {
    unquoted(text).matches(name).count()
}

fn unquoted(text: &str) -> String {
    text.replace(['"', '\'', '\\'], "")
}

/// Whether `text` holds a shortcut the shell reads as the home folder.
pub(in crate::pretool) fn reads_home(text: &str) -> bool {
    text.contains('~') || text.contains("$HOME") || text.contains("${HOME")
}

/// Whether anything outside the words in `found` may still read or set HOME.
/// `HEAD~1`, `HOME.md` and `"about ~5 rows"` do neither.
fn left_over(command: &str, commands: &[Simple], found: &[&Word]) -> bool {
    let kept = |at: &usize| !found.iter().any(|word| (word.start..word.end).contains(at));
    let before = |at: usize| command[..at].chars().next_back();
    let inside = |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
    let variable = command
        .match_indices("HOME")
        .map(|(at, _)| at)
        .filter(kept)
        .any(|at| {
            let (first, next) = (before(at), command[at + 4..].chars().next());
            let named = first.is_none_or(|c| c.is_whitespace() || "/\"'".contains(c))
                && next.is_some_and(|c| "./-".contains(c));
            !named && !inside(first) && !inside(next)
        });
    let shortcut = command
        .match_indices('~')
        .map(|(at, _)| at)
        .filter(kept)
        .any(|at| {
            let next = command[at + 1..].chars().next();
            let text = next.is_some_and(|c| c.is_ascii_digit())
                && commands
                    .iter()
                    .flat_map(|simple| simple.words.iter())
                    .any(|word| {
                        (word.start..word.end).contains(&at)
                            && quoted_text(&command[word.start..word.end])
                    });
            !before(at).is_some_and(|c| c.is_ascii_alphanumeric()) && !text
        });
    variable || shortcut
}

/// Whether `word` is one quoted text the shell expands nothing in.
fn quoted_text(word: &str) -> bool {
    ['"', '\''].into_iter().any(|quote| {
        word.strip_prefix(quote)
            .and_then(|rest| rest.strip_suffix(quote))
            .is_some_and(|inner| !inner.contains([quote, '$', '`', '\\']))
    })
}

/// What follows the home folder in a word that starts with it and is plain
/// from there on. A quoted `~` is a folder of that name, so only the variable
/// may stand in double quotes.
fn below_home(word: &str) -> Option<&str> {
    let unquoted = word
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'));
    let rest = match unquoted {
        Some(inner) => after_variable(inner)?,
        None => word
            .strip_prefix("~/")
            .or_else(|| after_variable(word))
            .or_else(|| word.strip_prefix("\"$HOME\"/"))
            .or_else(|| word.strip_prefix("\"${HOME}\"/"))?,
    };
    let named = !rest.is_empty()
        && rest.chars().all(plain)
        && rest.split('/').all(|part| !matches!(part, "." | ".."));
    named.then_some(rest)
}

fn after_variable(word: &str) -> Option<&str> {
    word.strip_prefix("$HOME/")
        .or_else(|| word.strip_prefix("${HOME}/"))
}

/// Whether this command starts a program below the home folder, or names an
/// interpreter whose first operand is a script there, by either spelling.
/// Settings may stand before either, and a runner such as `timeout 30` before
/// the interpreter.
fn runs_from_home(simple: &Simple, text: &str, home: &str) -> bool {
    let words: Vec<&str> = simple
        .words
        .iter()
        .map(|word| &text[word.start..word.end])
        .collect();
    let there = |word: &str| lies_there(word, home);
    words
        .iter()
        .find(|word| !assigns(word))
        .is_some_and(|word| there(word))
        || (0..words.len()).any(|at| {
            interpreter(words[at]) && operand(words[at], &words[at + 1..]).is_some_and(there)
        })
}

/// Whether `word` is a path below the home folder, by either spelling.
fn lies_there(word: &str, home: &str) -> bool {
    below_home(word).is_some()
        || word
            .strip_prefix(home.trim_end_matches('/'))
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Whether any word of this command is a path below the home folder. Settings
/// and runners may stand before a program, so its place does not matter.
fn names_home(simple: &Simple, text: &str, home: &str) -> bool {
    simple
        .words
        .iter()
        .any(|word| lies_there(&text[word.start..word.end], home))
}

/// Whether this command runs inside a word of another one, as in
/// `s=$(~/bin/report); echo "$s"`. What it prints becomes part of another
/// command, so such a line keeps the review its own spelling gets.
fn inside_a_word(simple: &Simple, commands: &[Simple], redirects: &[Redirect]) -> bool {
    simple.words.first().is_some_and(|first| {
        commands
            .iter()
            .flat_map(|other| {
                let fed = other.here_strings.iter().map(|(_, word)| word);
                other.words.iter().chain(fed)
            })
            .chain(redirects.iter().map(|redirect| &redirect.target))
            .any(|word| word.start < first.start && first.start < word.end)
    })
}

/// The script `interpreter` runs with `words`: the first that is neither an
/// option nor an option's value.
fn operand<'a>(interpreter: &str, words: &'a [&'a str]) -> Option<&'a str> {
    match interpreter.rsplit('/').next().unwrap_or(interpreter) {
        name if name.starts_with("python") => {
            first_operand(words, PYTHON_VALUE_OPTIONS, &["-c", "-m", "-"])
        }
        "node" | "nodejs" => {
            let inline = &["-e", "--eval", "-p", "--print", "-"];
            first_operand(words, NODE_VALUE_OPTIONS, inline)
        }
        _ => shell_operand(words),
    }
}

/// The same for a shell, where `+` sets options too and a group such as
/// `-euo` takes a value when it ends in `o` or `O`.
fn shell_operand<'a>(words: &'a [&'a str]) -> Option<&'a str> {
    let mut rest = words.iter();
    while let Some(word) = rest.next() {
        if !word.starts_with(['-', '+']) {
            return Some(word);
        }
        if !word.starts_with("--") && word.ends_with(['o', 'O']) {
            rest.next();
        }
    }
    None
}

fn interpreter(word: &str) -> bool {
    let name = word.rsplit('/').next().unwrap_or(word);
    let python = name
        .strip_prefix("python")
        .is_some_and(|version| version.chars().all(|c| c.is_ascii_digit() || c == '.'));
    python || SHELLS.contains(&name)
}

/// Whether this command may change HOME without naming it. Settings may stand
/// before its program, and quotes inside a name change nothing.
fn unsettled(simple: &Simple, text: &str) -> bool {
    let mut words = simple
        .words
        .iter()
        .map(|word| &text[word.start..word.end])
        .skip_while(|word| assigns(word));
    let Some(spelling) = words.next() else {
        return false;
    };
    let program = unquoted(spelling);
    (program.contains('$') && below_home(spelling).is_none())
        // `a[n]=x` works out `n`.
        || (program.contains('[') && program != "[")
        || UNSETTLED.contains(&program.as_str())
        || (program == "printf" && words.next().is_some_and(may_name_a_variable))
        || (SETTERS.contains(&program.as_str())
            && !words.all(|word| {
                sets_a_plain_name(word)
                    && (!DECLARERS.contains(&program.as_str())
                        || declares_plainly(&program, &unquoted(word)))
            }))
}

/// Whether an operand of a declaring command makes no array, number or second
/// name for another variable. `declare` reads an array out of a value too, so
/// a value of its own has to be literal; `export` never does.
fn declares_plainly(program: &str, word: &str) -> bool {
    match word.strip_prefix('-') {
        Some(options) => options.chars().all(|c| "gplrux".contains(c)),
        None => matches!(program, "export" | "readonly") || !word.contains(['$', '[', '(']),
    }
}

/// Whether the shell may work out a number somewhere in `text`: in a variable
/// that holds one, in a subscript or in the offset of `${name:offset}`.
fn works_out_a_number(text: &str) -> bool {
    let plain = unquoted(text);
    let counts = |inner: &str| {
        inner.contains('[')
            || inner.split_once(':').is_some_and(|(_, rest)| {
                !rest.starts_with(['-', '=', '?', '+'])
                    && rest.contains(|c: char| c.is_ascii_alphabetic() || c == '_')
            })
    };
    plain
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .any(|name| NUMBERS.contains(&name))
        || plain
            .split("${")
            .skip(1)
            .any(|rest| counts(rest.split('}').next().unwrap_or(rest)))
}

/// Whether `word` is a setting such as `MODE=fast`.
fn assigns(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

/// Whether the first word after `printf` may be its `-v`, the one option it
/// has. Any other word is the text it prints, and so is all that follows.
fn may_name_a_variable(word: &str) -> bool {
    let word = unquoted(word);
    let opens = |text: &str| text.starts_with(['$', '{', '*', '?', '[']);
    opens(&word)
        || word
            .strip_prefix('-')
            .is_some_and(|rest| rest.starts_with('v') || opens(rest))
}

/// Whether a setter's operand spells the name it sets as it stands, so that
/// HOME would show in the text. `HO"ME"=x` and `"$name"` do not.
fn sets_a_plain_name(word: &str) -> bool {
    word.trim_matches(['"', '\''])
        .split('=')
        .next()
        .is_some_and(|name| {
            name.chars()
                .all(|c| c.is_ascii_alphanumeric() || "_-+".contains(c))
        })
}

#[cfg(test)]
#[path = "home_script_spelling_tests.rs"]
mod tests;
