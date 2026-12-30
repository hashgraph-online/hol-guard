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
use spare::{literal_below, parts, Place, Spare};

/// Whether a later part of `text` writes, replaces or deletes the name an
/// earlier `mv` gave to a file that is there now.
pub(in crate::pretool) fn overwrites_what_it_moved(text: &str, cwd: &Path) -> bool {
    // The files a command writes are cut from the text the checks are given.
    let written = super::super::launch_folder::written();
    let text = written.as_ref().map_or(text, |written| written.text());
    // Most commands move nothing, and this reads a file name.
    if !text.contains("mv") {
        return false;
    }
    let text = super::quotes::without_heredoc_bodies(text);
    let text = super::quotes::without_ansi_c_quotes(&text);
    let text = crate::pretool::generic::ungroup(&text).unwrap_or(text);
    let folders = [cwd.to_path_buf()];
    let mut steps = Vec::new();
    if !read_steps(&text, 0, &mut steps) {
        return true;
    }
    let mut moved: Vec<Spare> = Vec::new();
    // The folder each open shell is in, the outermost shell first.
    let mut entered = vec![Place {
        number: 0,
        path: Some(cwd.to_path_buf()),
        depth: 0,
    }];
    let mut reached = 0;
    steps.into_iter().any(|step| {
        // A shell starts where its caller is, and a `cd` in it ends with it.
        entered.truncate(step.shells + 1);
        let mut place = entered.last().cloned().unwrap_or_default();
        if changes_folder(&step.text) {
            reached += 1;
            place = place.after(&step.text, reached);
        }
        entered.truncate(step.shells);
        entered.push(place.clone());
        let replaced = replaced(&step.text, &folders);
        replaced.iter().any(|name| {
            moved
                .iter()
                .any(|spare| spare.is(name, &place) || spare.holds(name, &place))
        }) || {
            let more = moved_to(&step.text, &folders, &place, &moved);
            moved.extend(more);
            false
        }
    })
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

/// The names an `mv` of something that is there gives it, each with how many
/// of its last parts tell it apart: the name written last, and that name with
/// the old one behind it, for a folder. What a folder entered on the way holds
/// is not looked up, and neither is a source the shell has yet to work out. A
/// source that an `earlier` move put there is moved on with what it holds.
fn moved_to(own: &str, folders: &[PathBuf], place: &Place, earlier: &[Spare]) -> Vec<Spare> {
    let Some((_, words)) = program(own).filter(|(name, _)| name == "mv") else {
        return Vec::new();
    };
    let (mut names, mut folder, mut plain) = (Vec::new(), None, false);
    let mut words = words.iter().map(|word| super::paths::unquoted(word));
    while let Some(word) = words.next() {
        if plain || !word.starts_with('-') || word == "-" {
            names.push(word);
        } else if word == "--" {
            plain = true;
        } else if let Some(long) = word.strip_prefix("--") {
            // A long option may be cut short.
            let (option, path) = long
                .split_once('=')
                .map_or((long, None), |(option, path)| (option, Some(path)));
            if "target-directory".starts_with(option) {
                folder = path.or_else(|| words.next());
            }
        } else if let Some((_, path)) = word.split_once('t') {
            folder = Some(path)
                .filter(|path| !path.is_empty())
                .or_else(|| words.next());
        }
    }
    let Some(target) = folder.or_else(|| names.pop()) else {
        return Vec::new();
    };
    let before = |source: &str| {
        earlier.iter().rev().find_map(|spare| {
            if spare.is(source, place) {
                return Some(spare.origin.clone());
            }
            let path = spare.within(source, place)?;
            path.symlink_metadata().is_ok().then_some(Some(path))
        })
    };
    let origin = |source: &str| {
        before(source).unwrap_or_else(|| {
            let path = place.path.as_ref().filter(|_| literal_below(source))?;
            Some(path.join(parts(source).join("/")))
        })
    };
    let there = |source: &&str| {
        place.number != 0
            || source.contains(['$', '`', '*', '?', '[', '{', '~'])
            || before(source).is_some()
            || folders
                .iter()
                .any(|folder| folder.join(source).symlink_metadata().is_ok())
    };
    let spare = |name, last, origin| Spare {
        name,
        last,
        place: place.number,
        origin,
    };
    names.retain(there);
    let mut spares: Vec<Spare> = names
        .iter()
        .map(|source| {
            let name = format!("{target}/{}", last_part(source));
            spare(name, 2, origin(source))
        })
        .collect();
    if let [source, ..] = names[..] {
        // What goes into a folder that is there keeps its own name in it.
        let folder = place.path.as_ref().map(|path| path.join(target));
        let renamed = names.len() == 1 && !folder.is_some_and(|path| path.is_dir());
        let origin = origin(source).filter(|_| renamed);
        spares.push(spare(target.to_owned(), 1, origin));
    }
    spares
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
    let mut words = shell_tokens(bare, plain)
        .ok()?
        .into_iter()
        .skip_while(|word| {
            word.is_empty()
                || matches!(word.as_str(), "builtin" | "command" | "env" | "nohup")
                || matches!(
                    word.as_str(),
                    "do" | "then" | "else" | "if" | "while" | "until"
                )
                || matches!(word.as_str(), "{" | "!" | "exec")
                || sets_a_variable(word)
        });
    let name = crate::executable_basename(&words.next()?).to_owned();
    Some((name, words.collect()))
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

fn last_part(name: &str) -> &str {
    let name = super::paths::unquoted(name).trim_end_matches('/');
    name.rsplit('/').next().unwrap_or(name)
}

#[cfg(test)]
#[path = "workspace_contained_entry_harm_written_over_tests.rs"]
mod tests;
