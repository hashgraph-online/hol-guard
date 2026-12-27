//! A loop that runs a script the text names beside a looked-up value.
//!
//! `export REV=$(git rev-parse HEAD); for j in 1 2; do bash tools/show.sh $j;
//! done` blocked with no approval left to give, while the same launch in a
//! plain sequence, or in the same loop with the value typed out, reached
//! review. The loop reader refuses an interpreter because a kept value may
//! become the text it runs. That cannot happen where the launch spells its
//! script or module before any variable: every later word is an argument that
//! script receives.

use super::compound::split_unquoted;
use super::substitution::{hands_to_a_named_program, names_an_ordinary_setting};
use super::{is_assignment, INTERPRETERS, SHELL_PREFIXES};
use crate::pretool::generic::chain_literals::shell_variable::ordinary_shell_variable;

/// `text` with the interpreter of every launch that names its script or
/// module read as `true`, and with a literal `timeout 60` in front of a plain
/// program left out, so the interpreter check judges only the others.
/// `None` when no launch does, when a quote is open, or when the text sets a
/// name that could pick another program or what one loads: beside such a name
/// the script the launch spells is not all that runs.
pub(super) fn without_named_launches(text: &str) -> Option<String> {
    let ends = |character| matches!(character, ';' | '&' | '|' | '\n' | '(' | ')');
    let mut read = String::with_capacity(text.len());
    let (mut copied, mut at, mut dropped) = (0, 0, false);
    for piece in split_unquoted(text, ends)? {
        let mut start = at;
        // Each separator is one ASCII character, so the next piece or word
        // begins one byte past the end of this one.
        at += piece.len() + 1;
        let mut words = Vec::new();
        for word in split_unquoted(piece, char::is_whitespace)? {
            if !word.is_empty() {
                words.push((start, word));
            }
            // `split_unquoted` splits at one character of any width.
            start += word.len();
            start += text[start..].chars().next().map_or(0, char::len_utf8);
        }
        let Some(program) = program_position(&words)? else {
            continue;
        };
        let (begins, word) = words[program];
        let operands: Vec<String> = words[program + 1..]
            .iter()
            .map(|(_, word)| (*word).to_owned())
            .collect();
        if !spelled_plainly(word) {
            continue;
        }
        let name = word.rsplit('/').next().unwrap_or(word);
        // `timeout 60 make check` runs what `make check` runs, and what is
        // left is judged as those words alone would be.
        if program >= 2 && words[program - 2].1 == "timeout" {
            read.push_str(&text[copied..words[program - 2].0]);
            copied = begins;
            dropped = true;
        }
        // A glob can expand to an option: `bash ?c "$s"` runs `$s` as code
        // beside a file named `-c`.
        let globbed = operands
            .iter()
            .find(|word| !word.starts_with('-'))
            .is_some_and(|script| script.contains(['*', '?', '[']));
        if !globbed && INTERPRETERS.contains(&name) && hands_to_a_named_program(name, &operands) {
            read.push_str(&text[copied..begins]);
            read.push_str("true");
            copied = begins + word.len();
            dropped = true;
        }
    }
    read.push_str(&text[copied..]);
    dropped.then_some(read)
}

/// Where the program of a simple command stands, past the words that open a
/// loop or conditional body, its settings and a literal `timeout`. The outer
/// `None` refuses the whole text, for a name that may steer a program.
fn program_position(words: &[(usize, &str)]) -> Option<Option<usize>> {
    let mut at = 0;
    while let Some((_, word)) = words.get(at) {
        // `> log read PATH` runs `read`: a redirect may stand first.
        if let Some(names_its_target) = redirect(word) {
            at += if names_its_target { 1 } else { 2 };
            continue;
        }
        if is_assignment(word) {
            sets_an_ordinary_name(word).then_some(())?;
        } else if *word == "timeout" && words.get(at + 1).is_some_and(|(_, time)| duration(time)) {
            at += 1;
        } else if !SHELL_PREFIXES.contains(word) && *word != "{" {
            break;
        }
        at += 1;
    }
    let Some((_, program)) = words.get(at) else {
        return Some(None);
    };
    let mut operands = without_redirects(words[at + 1..].iter().map(|(_, word)| *word));
    let ordinary = match *program {
        "for" | "select" => operands.take(1).all(ordinary_shell_variable),
        // `-aNAME` hands the option the name it sets.
        "read" => operands.all(|word| match word.strip_prefix('-') {
            Some(options) => options
                .split_once(['a', 'A'])
                .is_none_or(|(_, name)| name.is_empty() || ordinary_shell_variable(name)),
            None => ordinary_shell_variable(word),
        }),
        "export" | "declare" | "typeset" | "readonly" | "local" => {
            operands.all(|word| is_assignment(word) && sets_an_ordinary_name(word))
        }
        "unset" | "mapfile" | "readarray" | "getopts" | "enable" | "hash" | "set" | "setopt"
        | "shopt" => false,
        _ => true,
    };
    ordinary.then_some(Some(at))
}

/// The operands without the redirects between them. A redirect ends no
/// command: `read -r < list.txt PATH` still sets `PATH`. A word that glues one
/// to other text, as in `PATH<list.txt`, stays, and no check accepts it.
fn without_redirects<'a>(words: impl Iterator<Item = &'a str>) -> impl Iterator<Item = &'a str> {
    let mut target = false;
    words.filter(move |word| {
        if std::mem::take(&mut target) {
            return false;
        }
        let Some(names_its_target) = redirect(word) else {
            return true;
        };
        target = !names_its_target;
        false
    })
}

/// Whether `word` is a redirect and, if so, whether it holds its own target.
fn redirect(word: &str) -> Option<bool> {
    let redirect = word.trim_start_matches(|c: char| c.is_ascii_digit());
    (redirect.starts_with(['<', '>']) && !redirect.starts_with("<("))
        .then(|| !redirect.trim_start_matches(['<', '>', '|', '&']).is_empty())
}

/// Whether `NAME=...` sets a name no shell or program reads for itself.
fn sets_an_ordinary_name(word: &str) -> bool {
    names_an_ordinary_setting(word)
        || word
            .split_once('=')
            .is_some_and(|(name, _)| ordinary_shell_variable(name))
}

fn spelled_plainly(word: &str) -> bool {
    word.chars()
        .all(|letter| letter.is_ascii_alphanumeric() || "_./-".contains(letter))
}

fn duration(word: &str) -> bool {
    let digits = word.strip_suffix(['s', 'm', 'h']).unwrap_or(word);
    !digits.is_empty() && digits.chars().all(|digit| digit.is_ascii_digit())
}

#[cfg(test)]
#[path = "native_command_unmodeled_named_launch_tests.rs"]
mod tests;
