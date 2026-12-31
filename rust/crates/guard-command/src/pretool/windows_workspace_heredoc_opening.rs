//! The opening line of a fed Python program, with more on it than the plain
//! form: `python3 -B - <<'TAG' 2>&1 | tail -5`.
//!
//! Only the workspace sandbox reads this. The program is planned as the plain
//! heredoc it is, so it is judged as one, and what the line does with the
//! output is what the same words do after a `python3 -c`.

use super::{lex, run, split_in, Action, Chain, Program, Reading, Stderr};
use std::path::Path;

/// `command` with a plain opening line, and what stood after the tag there.
/// `None` when the line is plain already or is not one of a heredoc.
fn plainly_opened(command: &str) -> Option<(String, &str)> {
    let mut start = 0;
    let line = command.split('\n').find(|line| {
        let found = line.contains("<<");
        if !found {
            start += line.len() + 1;
        }
        found
    })?;
    // Bash splits words at a space or a tab. Any other white space, and a
    // carriage return, is part of the word it stands in.
    if line
        .chars()
        .any(|c| !matches!(c, ' ' | '\t') && (c.is_whitespace() || c.is_control()))
    {
        return None;
    }
    let (before, after) = line.split_once("<<")?;
    if after.starts_with(['-', '<']) {
        return None;
    }
    let after = after.trim_start_matches([' ', '\t']);
    let quote = after.chars().next().filter(|first| "'\"".contains(*first));
    let named = &after[quote.map_or(0, char::len_utf8)..];
    let length = named
        .find(|character: char| !character.is_ascii_alphanumeric() && character != '_')
        .unwrap_or(named.len());
    let mut end = after.len() - named.len() + length;
    if let Some(quote) = quote {
        if !named[length..].starts_with(quote) {
            return None;
        }
        end += quote.len_utf8();
    }
    let (tag, rest) = after.split_at(end);
    if length == 0 || !(rest.is_empty() || rest.starts_with([' ', '\t', '|'])) {
        return None;
    }
    let bare = without_bytecode_flag(before);
    let rest = rest.trim_matches([' ', '\t']);
    if rest.is_empty() && bare.is_none() {
        return None;
    }
    let before = bare.as_deref().unwrap_or(before);
    let body = &command[start + line.len()..];
    Some((format!("{}{before}<<{tag}{body}", &command[..start]), rest))
}

/// `before` without the `-B` of the Python that ends it. A contained run
/// writes no bytecode anyway: its environment says so, which `-I` would make
/// Python ignore, so the flag stays beside that one and the run is not read.
fn without_bytecode_flag(before: &str) -> Option<String> {
    let mut kept = before.trim_end_matches([' ', '\t']);
    let mut after = Vec::new();
    let mut dropped = false;
    loop {
        let at = kept.rfind([' ', '\t']).map_or(0, |at| at + 1);
        let word = &kept[at..];
        if !word.starts_with('-') {
            return (dropped && matches!(word, "python" | "python3")).then(|| {
                let flags: String = after.iter().rev().map(|word| format!(" {word}")).collect();
                format!("{kept}{flags} ")
            });
        }
        match word {
            "-B" => dropped = true,
            "-I" | "-IS" | "-SI" => return None,
            // Words after the lone `-` are the program's, not Python's.
            "-" if dropped || !after.is_empty() => return None,
            _ => after.push(word),
        }
        kept = kept[..at].trim_end_matches([' ', '\t']);
    }
}

/// `words` without the `-B` of a Python run, by the same rule.
pub(super) fn without_bytecode_word<'a>(words: &[&'a str]) -> Option<Vec<&'a str>> {
    // The one setting read in front of a Python run stays where it is.
    let at = usize::from(words.first()?.starts_with("PYTHONPATH="));
    if !matches!(words.get(at), Some(&("python" | "python3"))) {
        return None;
    }
    let (before, words) = words.split_at(at);
    let flags = words[1..]
        .iter()
        .take_while(|word| matches!(**word, "-B" | "-I" | "-S" | "-IS" | "-SI" | "-u"))
        .count();
    let (flags, rest) = words[1..].split_at(flags);
    if !flags.contains(&"-B") || flags.iter().any(|flag| flag.contains('I')) {
        return None;
    }
    let mut kept = before.to_vec();
    kept.push(words[0]);
    kept.extend(flags.iter().filter(|flag| **flag != "-B"));
    kept.extend(rest);
    Some(kept)
}

/// A list whose fed Python program is opened with more than the plain form.
pub(super) fn more_on_the_line(
    command: &str,
    workspace: &Path,
    home: Option<&str>,
    need_run: bool,
) -> Option<Chain> {
    let (plain, rest) = plainly_opened(command)?;
    let root = std::fs::canonicalize(workspace).ok()?;
    // The words after the tag are the shell's, read as after any program.
    let (tokens, exact) = lex(&format!("python3 -c pass {rest}")).ok()?;
    let read = run(&tokens, &root, &root, home, true).filter(|_| exact)?;
    if read.redirect.is_some() || !read.arguments.is_empty() {
        return None;
    }
    let mut chain = split_in(&plain, workspace, home, Reading::Boxed, need_run)?;
    let mut fed = chain
        .steps
        .iter_mut()
        .filter_map(|step| match &mut step.action {
            Action::Run(run) if matches!(run.program, Program::Python { .. }) => Some(run),
            _ => None,
        });
    let program = fed.next()?;
    if fed.next().is_some() || program.output.is_some() || program.stderr != Stderr::Keep {
        return None;
    }
    // Python calls a program fed to it `-`, and one it is given as a word
    // `-c`. A program that looks at its own name could tell the two apart.
    if matches!(&program.program, Program::Python { source, .. } if source.contains("argv")) {
        return None;
    }
    program.stderr = read.stderr;
    program.output = read.output;
    Some(chain)
}

#[cfg(test)]
#[path = "windows_workspace_heredoc_opening_tests.rs"]
mod tests;
