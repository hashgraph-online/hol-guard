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
    let parts = split_top_level_commands(&text);
    let folders = [cwd.to_path_buf()];
    let mut moved: Vec<String> = Vec::new();
    let mut elsewhere = false;
    let mut parts = parts.iter().flat_map(|part| split_top_level_pipes(part));
    parts.any(|own| {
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
    let bare = crate::native_command_controls::without_output_redirections(own);
    let words = shell_tokens(&bare, false).ok()?;
    let mut words = words
        .into_iter()
        .map(|word| word.trim_start_matches('(').to_owned())
        .skip_while(|word| {
            word.is_empty() || matches!(word.as_str(), "builtin" | "command" | "env" | "nohup")
        });
    let name = crate::executable_basename(&words.next()?).to_owned();
    Some((name, words.collect()))
}

/// Whether `sed` or `perl` edits in place with nothing but substitutions that
/// leave the rest of each file as it was. Options that print only some lines,
/// scripts read from a file and any other command are not told apart here.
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
        // `-i.bak` keeps a copy as well.
        let option = word.split('.').next().unwrap_or(word);
        let backup = option != word && matches!(option, "-i" | "-pi" | "-Ei" | "-ri");
        if !word.starts_with('-') {
            operands.push(word);
            continue;
        }
        if !options.contains(&option) || (option != word && !backup) {
            return false;
        }
        in_place |= option.contains('i');
        prints |= option.contains('p');
        if option.ends_with('e') && option != "--in-place" {
            scripted = true;
            if !words.next().is_some_and(substitutes_part) {
                return false;
            }
        }
    }
    operands.retain(|word| !word.is_empty());
    let script = operands.first().copied().filter(|_| name == "sed");
    in_place && prints && (scripted || script.is_some_and(substitutes_part))
}

/// Whether a script holds only substitutions of a pattern that starts with two
/// plain characters, so that a line without them stays.
fn substitutes_part(script: &str) -> bool {
    let named = |pair: &[char]| {
        pair[0] == '$' && (pair[1].is_ascii_alphanumeric() || "_({!?*@#$-".contains(pair[1]))
    };
    let characters: Vec<char> = script.chars().collect();
    if script.contains(['`', '{', '@', '\n']) || characters.windows(2).any(named) {
        return false;
    }
    let mut rest = script.trim();
    while !rest.is_empty() {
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
        let Some((_, after)) = up_to(after, mark) else {
            return false;
        };
        let start = pattern.strip_prefix('^').unwrap_or(pattern);
        let plain = |own: char| own.is_alphanumeric() || " _-=:\"'<>/,".contains(own);
        if pattern.contains('|') || start.chars().take_while(|own| plain(*own)).count() < 2 {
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
    !script.trim().is_empty()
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
    fn an_edit_in_place_of_the_moved_file_keeps_it() {
        let ws = crate::pretool::workspace_contained_tests::workspace("written-over-edit", true);
        std::fs::write(ws.join("draft.txt"), "port = 1\n").unwrap();
        for (edit, held) in [
            ("sed -i 's/port = 1/port = 2/' spare.txt", false),
            ("sed -i '' 's/port = 1/port = 2/' spare.txt", false),
            ("sed -i.bak -e 's|^port = .*|port = 2|g' spare.txt", false),
            ("sed -E -i '1s/port/host/; s/one/two/' spare.txt", false),
            ("perl -pi -e 's/port = 1/port = 2/' spare.txt", false),
            ("perl -i -pe 's/port = 1/port = 2/g' spare.txt", false),
            // These lose what the file held.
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
