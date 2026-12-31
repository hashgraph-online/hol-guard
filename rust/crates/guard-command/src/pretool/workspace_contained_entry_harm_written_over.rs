//! A file given another name and then written over under it, as in
//! `mv notes.txt spare.txt && printf x > spare.txt`.
//!
//! The move alone loses nothing, and the write alone would make a new file.
//! Together they lose the moved work, which no check of one part sees.

use crate::data_flow::{split_top_level_commands, split_top_level_pipes};
use crate::parser_segments::shell_tokens;
use guard_contracts::PreToolResultV1;
use std::path::{Path, PathBuf};

#[path = "workspace_contained_entry_harm_written_over_spare.rs"]
mod spare;
use spare::{Place, Spare};

/// Whether a later part of `text` writes, replaces or deletes the name an
/// earlier `mv` gave to a file that is there now.
pub(in crate::pretool) fn overwrites_what_it_moved(text: &str, cwd: &Path) -> bool {
    // The files a command writes are cut from the text the checks are given.
    let written = super::super::launch_folder::written();
    let text = written.as_ref().map_or(text, |written| written.text());
    // Most commands move nothing, and this reads a file name.
    if !may_move(text) {
        return false;
    }
    let text = super::quotes::without_heredoc_bodies(text);
    let text = super::quotes::without_ansi_c_quotes(&text);
    let sure = runs_every_step(&text).then(|| text.clone());
    let stops = sure.is_some() && stops_at_a_failure(&text);
    let text = crate::pretool::generic::ungroup(&text).unwrap_or(text);
    let folders = [cwd.to_path_buf()];
    let mut steps = Vec::new();
    if !read_steps(&text, 0, &mut steps) {
        return true;
    }
    // A shell may end well before its last step, as at an `exit 0`, and what
    // follows that shell still runs.
    let halts = stops && steps.windows(2).all(|two| two[0].shells <= two[1].shells);
    let mut moved: Vec<Spare> = Vec::new();
    // The folders each open shell may be in, the outermost shell first.
    let mut entered = vec![vec![Place {
        number: 0,
        path: Some(cwd.canonicalize().unwrap_or_else(|_| cwd.to_path_buf())),
    }]];
    let mut reached = 0;
    steps.into_iter().any(|step| {
        // A shell starts where its caller is, and a `cd` in it ends with it.
        entered.truncate(step.shells + 1);
        let mut places = entered.last().cloned().unwrap_or_default();
        if changes_folder(&step.text) {
            reached += 1;
            match spare::after(&places, &step.text, reached, &moved, halts) {
                Some(led) => places = led,
                None => return true,
            }
        }
        entered.truncate(step.shells);
        entered.push(places.clone());
        let replaced = replaced(&step.text, &folders);
        if replaced.iter().any(|name| {
            places
                .iter()
                .any(|place| moved.iter().any(|spare| spare.is(name, place)))
        }) {
            return true;
        }
        spare::follow(
            &step.text,
            &places,
            &mut moved,
            sure.is_some(),
            sure.as_deref().filter(|_| halts),
        );
        moved.len() > spare::SPARES
    })
}

/// Whether `text` may name `mv`, in quotes, with its letters written out or
/// over two lines.
fn may_move(text: &str) -> bool {
    let named = |text: &str| {
        let bare: String = text
            .chars()
            .filter(|own| !matches!(own, '\'' | '"' | '\\'))
            .collect();
        bare.to_ascii_lowercase().contains("mv")
    };
    text.contains("$'") || named(text) || named(&text.replace("\\\n", ""))
}

/// Whether each step of `text` runs when a later one does. Steps joined in one
/// way only, all by `&&` or none of them, do. A program that takes a folder
/// away or puts a link there makes a later step uncertain.
fn runs_every_step(text: &str) -> bool {
    const UNSURE: &[&str] = &[
        "if", "while", "until", "for", "case", "select", "function", "alias", "exec", "eval",
        "source", "trap", "env", "nohup", "nice", "timeout", "setsid", "stdbuf", "sudo", "doas",
        "CDPATH", "CD", "rm", "rmdir", "unlink", "ln", "chmod", "popd", "pushd",
    ];
    let steps = text.replace("&&", "\u{0}");
    let mixed = steps.contains('\u{0}') && steps.contains([';', '\n']);
    if mixed || steps.contains(['|', '&', '(', '{']) {
        return false;
    }
    !text
        .split(|own: char| !own.is_ascii_alphanumeric())
        .any(|word| UNSURE.contains(&word))
}

/// Whether a step of `text` that fails keeps the later ones from running. After
/// a `;` they run all the same, so a `mv` or a `cd` that could not be done
/// leaves the file, or the shell, where it was.
fn stops_at_a_failure(text: &str) -> bool {
    text.contains("&&") && !text.contains([';', '\n', '!'])
}

fn changes_folder(own: &str) -> bool {
    program(own).is_some_and(|(name, _)| matches!(name.as_str(), "cd" | "pushd" | "popd"))
}

/// How many shells inside one another are read. A command with more is asked
/// about.
const NESTED_SHELLS: usize = 4;

/// One part of a command, and how many shells it is inside.
struct Step {
    text: String,
    shells: usize,
}

/// Add the parts of `text` in order, with the script handed to a shell, as in
/// `bash -c 'mv a b; mv c b'`, read as the parts it runs. `false` when the
/// shells go deeper than is read.
fn read_steps(text: &str, shells: usize, steps: &mut Vec<Step>) -> bool {
    for part in split_top_level_commands(text) {
        for text in split_top_level_pipes(&part) {
            let script = shell_script(&text);
            steps.push(Step { text, shells });
            let Some(script) = script else { continue };
            if shells == NESTED_SHELLS || !read_steps(&script, shells + 1, steps) {
                return false;
            }
        }
    }
    true
}

/// The script when `own` hands one to a shell on its command line, without
/// the text and the brackets in it that are no commands.
fn shell_script(own: &str) -> Option<String> {
    let (name, words) = program_words(own, true)?;
    let script = crate::shell_secret_read_support::shell_command_string(&name, &words).0?;
    if only_checks_syntax(&words) {
        return None;
    }
    let script = if script.starts_with(['-', '+']) {
        script_behind_options(&words)?
    } else {
        script
    };
    let script = super::quotes::without_heredoc_bodies(&script);
    let script = super::quotes::without_ansi_c_quotes(&script);
    Some(crate::pretool::generic::ungroup(&script).unwrap_or(script))
}

/// The script behind options that follow `-c`, as in `bash -c -i 'mv a b'`: a
/// shell runs the first word that is no option and no option's value.
fn script_behind_options(words: &[String]) -> Option<String> {
    let mut words = words.iter();
    while let Some(word) = words.next() {
        if !word.starts_with(['-', '+']) {
            return Some(word.clone());
        }
        if !word.starts_with("--") && word.ends_with(['o', 'O']) {
            words.next();
        }
    }
    None
}

/// Whether a shell given `words` reads its script and runs none of it, as with
/// `bash -n -c`. An interactive shell ignores `-n` and `+n` takes it back, so
/// no option but these may stand beside it.
fn only_checks_syntax(words: &[String]) -> bool {
    let options: Vec<&str> = words
        .iter()
        .map(String::as_str)
        .take_while(|word| word.starts_with(['-', '+']))
        .collect();
    let given = |own: char| options.iter().any(|word| word.contains(own));
    let known = |word: &&str| {
        word.strip_prefix('-')
            .is_some_and(|letters| letters.chars().all(|own| "celnuvx".contains(own)))
    };
    given('n') && given('c') && options.iter().all(known)
}

/// Ask about a command the sandbox would run but for the file it writes over.
/// Without the sandbox, the write behind a move is a block nobody can approve,
/// and here only the lost file is in question.
pub(in crate::pretool) fn ask(result: &mut PreToolResultV1) {
    result.minimum_action = "review".into();
    result.policy_action = "review".into();
    result.decision = "deny".into();
    result.explicitly_benign = false;
    result.reason_code = "native_command_review_required".into();
    result.reason = MOVED_OVER.into();
}

const MOVED_OVER: &str = concat!(
    "HOL Guard requires review because this command moves a file and then ",
    "writes over it under its new name, which loses the file. Writing to ",
    "another name avoids the review.",
);

/// Whether the file written over is all that keeps `result` out of the sandbox.
pub(in crate::pretool) fn asks(result: &PreToolResultV1) -> bool {
    result.minimum_action == "review" && result.reason == MOVED_OVER
}

/// The names one part writes over or deletes.
fn replaced(own: &str, folders: &[PathBuf]) -> Vec<String> {
    let mut names = super::paths::overwritten(own);
    let Some((name, words)) = program(own) else {
        return names;
    };
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    // An edit in place starts from the moved work and keeps the rest of it.
    if edits_part(&name, &words) {
        return names;
    }
    let lost = super::outputs::lost(&name, &words, folders).unwrap_or_default();
    // Moving the spare name on once more keeps the work.
    let again = usize::from(super::losses::renamed(&name, &words).is_some());
    names.extend(lost.into_iter().skip(again));
    names
}

/// The program of one part and its words, without its redirections.
fn program(own: &str) -> Option<(String, Vec<String>)> {
    program_words(own, false)
}

/// The same, with the quotes of each word taken off when `plain`.
fn program_words(own: &str, plain: bool) -> Option<(String, Vec<String>)> {
    let bare = crate::native_command_controls::without_redirections(own);
    // Taken off here and not from a word, which may be a script of its own.
    let bare = bare.trim_start_matches(|own: char| own == '(' || own.is_whitespace());
    let mut words = shell_tokens(bare, plain).ok()?.into_iter();
    let (mut wrapped, mut valued) = (false, false);
    let name = words.find_map(|word| {
        let name = unwritten(&word);
        if std::mem::take(&mut valued) {
            return None;
        }
        valued = wrapped && WITH_A_VALUE.contains(&name.as_str());
        // An option or a time belongs to the wrapper in front of it.
        if name.is_empty()
            || sets_a_variable(&word)
            || matches!(name.as_str(), "do" | "then" | "else" | "{" | "!")
            || matches!(name.as_str(), "if" | "while" | "until")
            || wrapped && name.starts_with(|own: char| own == '-' || own.is_ascii_digit())
        {
            return None;
        }
        wrapped = WRAPPERS.contains(&crate::executable_basename(&name));
        (!wrapped).then_some(name)
    })?;
    let name = crate::executable_basename(&name).to_ascii_lowercase();
    Some((name, words.collect()))
}

/// Programs that run the one named behind them.
const WRAPPERS: &[&str] = &[
    "builtin", "command", "doas", "env", "exec", "nice", "nohup", "setsid", "stdbuf", "sudo",
    "time", "timeout",
];

/// Their options that take the next word.
const WITH_A_VALUE: &[&str] = &[
    "-u", "-s", "-a", "-C", "-g", "--unset", "--signal", "--chdir", "--user",
];

/// `word` without its quotes and backslashes, as in `'mv'` or `m\v`.
fn unwritten(word: &str) -> String {
    if !word.contains(['\'', '"', '\\']) {
        return word.to_owned();
    }
    match shell_tokens(word, true).as_deref() {
        Ok([plain]) => plain.clone(),
        _ => word.to_owned(),
    }
}

/// Whether a word in front of the program is a setting such as `LC_ALL=C`.
fn sets_a_variable(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        !name.is_empty()
            && !name.starts_with(|own: char| own.is_ascii_digit())
            && name
                .chars()
                .all(|own| own.is_ascii_alphanumeric() || own == '_')
    })
}

/// Whether `sed` or `perl` edits one plainly named file in place with nothing
/// but substitutions of literal text, which leave the rest of it as it was.
/// BSD `sed` takes the word behind `-i` as a suffix and the next one as its
/// script, so a second name is not told apart from a script here.
fn edits_part(name: &str, words: &[&str]) -> bool {
    let options: &[&str] = match name {
        "sed" => &["-i", "-E", "-r", "-e", "-Ei", "-ri", "--in-place"],
        "perl" => &["-i", "-p", "-e", "-pi", "-pe"],
        _ => return false,
    };
    let (mut in_place, mut prints, mut scripted) = (false, name == "sed", false);
    let mut operands = Vec::new();
    let mut words = words.iter().copied();
    while let Some(word) = words.next() {
        if !word.starts_with('-') {
            operands.push(word);
            continue;
        }
        // `-i.bak` keeps a copy as well. A suffix can name another path.
        let (option, suffix) = word.split_once('.').unwrap_or((word, "bak"));
        let backup = option == word || matches!(option, "-i" | "-pi" | "-Ei" | "-ri");
        if !options.contains(&option)
            || !backup
            || !suffix.chars().all(|own| own.is_ascii_alphanumeric())
        {
            return false;
        }
        in_place |= option.contains('i');
        prints |= option.contains('p');
        if option.ends_with('e') && option != "--in-place" {
            if scripted || !words.next().is_some_and(substitutes_part) {
                return false;
            }
            scripted = true;
        }
    }
    operands.retain(|word| !word.is_empty());
    if !scripted && (name != "sed" || operands.is_empty() || !substitutes_part(operands.remove(0)))
    {
        return false;
    }
    // `perl` runs a name such as `make |`.
    let plain = |own: char| own.is_ascii_alphanumeric() || "._-/".contains(own);
    in_place && prints && matches!(operands[..], [file] if file.chars().all(plain))
}

/// Whether a script holds only a few substitutions of literal text, so that a
/// line keeps everything but that text.
fn substitutes_part(script: &str) -> bool {
    if script.contains(['`', '$', '{', '}', '[', ']', '@', '\n']) {
        return false;
    }
    let mut rest = script.trim();
    let mut count = 0;
    while !rest.is_empty() {
        count += 1;
        // The lines it is limited to.
        let from = rest.trim_start_matches(|own: char| own.is_ascii_digit() || own == ',');
        let Some(own) = from.strip_prefix('s') else {
            return false;
        };
        let Some(mark) = own.chars().next().filter(|mark| "/|#,:!%".contains(*mark)) else {
            return false;
        };
        let Some((pattern, after)) = up_to(&own[1..], mark) else {
            return false;
        };
        let Some((new, after)) = up_to(after, mark) else {
            return false;
        };
        if count > 3 || !literal(pattern) || new.replace("\\/", "").contains('\\') {
            return false;
        }
        let after =
            after.trim_start_matches(|own: char| own.is_ascii_digit() || "gpiI".contains(own));
        rest = after.trim_start();
        if !rest.is_empty() {
            let Some(next) = rest.strip_prefix(';') else {
                return false;
            };
            rest = next.trim();
        }
    }
    count > 0
}

/// Whether a pattern matches its own text and no other, in every dialect.
fn literal(pattern: &str) -> bool {
    let text = pattern.strip_prefix('^').unwrap_or(pattern);
    let text = text.replace("\\.", "_").replace("\\/", "/");
    let plain = |own: char| own.is_alphanumeric() || " _-=:\"'<>/,".contains(own);
    text.chars().count() > 1
        && text.chars().all(plain)
        && text.chars().any(|own| own.is_alphanumeric())
}

/// What stands before the next `mark` without a backslash, and what follows it.
fn up_to(text: &str, mark: char) -> Option<(&str, &str)> {
    let mut escaped = false;
    for (at, own) in text.char_indices() {
        if own == mark && !escaped {
            return Some((&text[..at], &text[at + own.len_utf8()..]));
        }
        escaped = own == '\\' && !escaped;
    }
    None
}

#[cfg(test)]
#[path = "workspace_contained_entry_harm_written_over_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "workspace_contained_entry_harm_written_over_spelled_tests.rs"]
mod spelled_tests;
