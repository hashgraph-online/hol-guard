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
}
