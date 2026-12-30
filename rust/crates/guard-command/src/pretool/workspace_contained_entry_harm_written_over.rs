//! A file given another name and then written over under it, as in
//! `mv notes.txt spare.txt && printf x > spare.txt`.
//!
//! The move alone loses nothing, and the write alone would make a new file.
//! Together they lose the moved work, which no check of one part sees.

use crate::data_flow::{split_top_level_commands, split_top_level_pipes};
use crate::parser_segments::shell_tokens;
use guard_contracts::PreToolResultV1;
use std::path::{Path, PathBuf};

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
    let text = crate::pretool::generic::ungroup(&text).unwrap_or(text);
    let folders = [cwd.to_path_buf()];
    let mut moved: Vec<String> = Vec::new();
    let mut elsewhere = false;
    steps(&text, NESTED_SHELLS).into_iter().any(|own| {
        let replaced = replaced(&own, &folders, &mut moved, &mut elsewhere);
        replaced.iter().any(|name| {
            moved.iter().any(|spare| {
                same(name, spare) || (elsewhere && last_part(name) == last_part(spare))
            })
        }) || {
            moved.extend(renamed_to(&own, &folders, elsewhere));
            false
        }
    })
}

/// How many shells inside one another are read.
const NESTED_SHELLS: usize = 4;

/// The parts of `text` in order, with the script handed to a shell, as in
/// `bash -c 'mv a b; mv c b'`, read as the parts it runs.
fn steps(text: &str, shells: usize) -> Vec<String> {
    let mut all = Vec::new();
    for part in split_top_level_commands(text) {
        for own in split_top_level_pipes(&part) {
            let script = (shells > 0).then(|| shell_script(&own)).flatten();
            all.push(own);
            if let Some(script) = script {
                all.extend(steps(&script, shells - 1));
            }
        }
    }
    all
}

/// The script when `own` hands one to a shell on its command line.
fn shell_script(own: &str) -> Option<String> {
    let (name, words) = program_words(own, true)?;
    crate::shell_secret_read_support::shell_command_string(&name, &words).0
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
fn replaced(
    own: &str,
    folders: &[PathBuf],
    moved: &mut [String],
    elsewhere: &mut bool,
) -> Vec<String> {
    let mut names = super::paths::overwritten(own);
    if moved.is_empty() {
        return names;
    }
    let Some((name, words)) = program(own) else {
        return names;
    };
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    *elsewhere |= matches!(name.as_str(), "cd" | "pushd" | "popd");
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

/// The new name when `own` is a plain rename of something that is there. What
/// a folder entered on the way holds is not looked up.
fn renamed_to(own: &str, folders: &[PathBuf], elsewhere: bool) -> Option<String> {
    let (name, words) = program(own)?;
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    let source = super::losses::renamed(&name, &words)?;
    let there = |folder: &PathBuf| folder.join(source).symlink_metadata().is_ok();
    (elsewhere || folders.iter().any(there)).then(|| words.last().map(|word| (*word).to_owned()))?
}

/// The program of one part and its words, without its redirections.
fn program(own: &str) -> Option<(String, Vec<String>)> {
    program_words(own, false)
}

/// The same, with the quotes of each word taken off when `plain`.
fn program_words(own: &str, plain: bool) -> Option<(String, Vec<String>)> {
    let bare = crate::native_command_controls::without_output_redirections(own);
    let words = shell_tokens(&bare, plain).ok()?;
    let mut words = words
        .into_iter()
        .map(|word| word.trim_start_matches('(').to_owned())
        .skip_while(|word| {
            word.is_empty()
                || matches!(word.as_str(), "builtin" | "command" | "env" | "nohup")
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

fn same(left: &str, right: &str) -> bool {
    let plain = |name: &str| -> Vec<String> {
        super::paths::unquoted(name)
            .split('/')
            .filter(|part| !matches!(*part, "" | "."))
            .map(str::to_owned)
            .collect()
    };
    plain(left) == plain(right)
}

fn last_part(name: &str) -> &str {
    let name = super::paths::unquoted(name).trim_end_matches('/');
    name.rsplit('/').next().unwrap_or(name)
}

#[cfg(all(test, unix))]
mod tests {
    use super::overwrites_what_it_moved;

    #[test]
    fn only_a_write_over_the_moved_file_counts() {
        let ws = crate::pretool::workspace_contained_tests::workspace("written-over", true);
        std::fs::write(ws.join("draft.txt"), "one\n").unwrap();
        for (command, held) in [
            ("mv draft.txt spare.txt && printf x > spare.txt", true),
            ("mv draft.txt spare.txt; printf x > ./spare.txt", true),
            ("mv draft.txt 'spare.txt' && cp other.txt spare.txt", true),
            ("command mv draft.txt spare.txt && rm spare.txt", true),
            ("mv draft.txt spare.txt && mv other.txt spare.txt", true),
            (
                "mv draft.txt spare.txt && cd . && printf x > spare.txt",
                true,
            ),
            ("mv draft.txt spare.txt", false),
            ("mv draft.txt spare.txt && cat spare.txt", false),
            ("mv draft.txt spare.txt && printf x > draft.txt", false),
            ("mv draft.txt spare.txt && printf x >> spare.txt", false),
            ("mv draft.txt spare.txt && mkdir -p out", false),
            ("mv draft.txt spare.txt && mv spare.txt last.txt", false),
            ("printf x > spare.txt && mv draft.txt spare.txt", false),
            ("mv absent.txt spare.txt; printf x > spare.txt", false),
        ] {
            assert_eq!(overwrites_what_it_moved(command, &ws), held, "{command}");
        }
    }

    #[test]
    fn a_script_handed_to_a_shell_is_read_like_its_own_steps() {
        let ws = crate::pretool::workspace_contained_tests::workspace("written-over-shell", true);
        std::fs::write(ws.join("draft.txt"), "one\n").unwrap();
        for (script, held) in [
            ("mv draft.txt spare.txt; mv other.txt spare.txt", true),
            ("mv draft.txt spare.txt && mv other.txt spare.txt", true),
            ("mv draft.txt spare.txt\nmv other.txt spare.txt", true),
            ("mv draft.txt spare.txt; printf x > spare.txt", true),
            ("LC_ALL=C mv draft.txt spare.txt; rm spare.txt", true),
            ("mv draft.txt spare.txt", false),
            ("mv draft.txt spare.txt; cat spare.txt", false),
            ("mv draft.txt spare.txt; mv other.txt draft.txt", false),
            ("mv draft.txt spare.txt; mv spare.txt last.txt", false),
        ] {
            for shell in [
                "bash -c",
                "sh -c",
                "/bin/bash -lc",
                "bash -e -c",
                "env LC_ALL=C bash -c",
                "LC_ALL=C bash -c",
                "cd . && bash -c",
            ] {
                let command = format!("{shell} '{script}'");
                assert_eq!(overwrites_what_it_moved(&command, &ws), held, "{command}");
            }
            let command = format!("sh -c \"bash -c '{script}'\"");
            assert_eq!(overwrites_what_it_moved(&command, &ws), held, "{command}");
        }
        // The two steps may also stand on both sides of the shell.
        for (command, held) in [
            (
                "bash -c 'mv draft.txt spare.txt' && mv other.txt spare.txt",
                true,
            ),
            (
                "mv draft.txt spare.txt && bash -c 'printf x > spare.txt'",
                true,
            ),
            ("bash -c 'mv draft.txt spare.txt' && cat spare.txt", false),
        ] {
            assert_eq!(overwrites_what_it_moved(command, &ws), held, "{command}");
        }
    }

    #[test]
    fn an_edit_in_place_of_the_moved_file_keeps_it() {
        let ws = crate::pretool::workspace_contained_tests::workspace("written-over-edit", true);
        std::fs::write(ws.join("draft.txt"), "port = 1\n").unwrap();
        for (edit, held) in [
            ("sed -i 's/port = 1/port = 2/' spare.txt", false),
            ("sed -i '' 's/port = 1/port = 2/' spare.txt", false),
            ("sed -i.bak -e 's|^port = 1|port = 2|g' spare.txt", false),
            ("sed -i 's/a\\.b/a\\/b/' ./spare.txt", false),
            ("sed -E -i '1s/port/host/; s/one/two/' spare.txt", false),
            ("perl -pi -e 's/port = 1/port = 2/' spare.txt", false),
            ("perl -i -pe 's/port = 1/port = 2/g' spare.txt", false),
            // These lose what the file held, or may.
            ("sed -i 's/^port = .*//' spare.txt", true),
            ("sed -i 's/  .*//' spare.txt", true),
            ("sed -i 's/ab[/]/;s|xy/;d;#|zz|' spare.txt", true),
            ("sed -i 's/ab/cd/' d spare.txt", true),
            ("sed -i 's/ab/c'$'\\x2f;d;#'/ spare.txt", true),
            ("sed -i -e 's/ab/cd/' {-e,d} spare.txt", true),
            ("sed -i.a/b -e 's/ab/cd/' spare.txt", true),
            ("sed -i 's/ab//;s/cd//;s/ef//;s/gh//' spare.txt", true),
            ("perl -pi.keep/* -e 's/ab/cd/' spare.txt", true),
            ("perl -pi -e 's/ab/cd/' spare.txt 'make |'", true),
            ("sed -i d spare.txt", true),
            ("sed -i 's/.*//' spare.txt", true),
            ("sed -i 's/p*.*//' spare.txt", true),
            ("sed -E -i 's/port|.*//' spare.txt", true),
            ("sed -i \"s/$X//\" spare.txt", true),
            ("sed -n -i 's/port/host/' spare.txt", true),
            ("sed -i -e 's/port/host/' -e d spare.txt", true),
            ("sed -i 's/port/host/; d' spare.txt", true),
            ("sed 's/port/host/w spare.txt' other.txt", true),
            ("perl -ni -e 's/port/host/' spare.txt", true),
            ("perl -i -e 's/port/host/' spare.txt", true),
            ("perl -pi -e '$_ = q()' spare.txt", true),
            ("perl -pi -e 's/port/host/; $_ = q()' spare.txt", true),
            ("sed -i 's/port/host/' spare.txt > spare.txt", true),
            (
                "sed -i 's/port/host/' spare.txt && printf x > spare.txt",
                true,
            ),
        ] {
            for joint in [" && ", "; "] {
                let command = format!("mv draft.txt spare.txt{joint}{edit}");
                assert_eq!(overwrites_what_it_moved(&command, &ws), held, "{command}");
            }
        }
    }
}
