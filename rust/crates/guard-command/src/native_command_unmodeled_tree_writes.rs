//! A Git command that changes its own working tree, beside a redirect that
//! writes outside it.
//!
//! `git checkout main; make check > /tmp/w/check.log` switches a branch and
//! keeps a log in a scratch folder. A tree Git writes may hold a committed
//! link, so a redirect after it could write through that link and its literal
//! path would no longer name the file (see `link_makers`). Git puts a link
//! only inside the tree it writes, though, and refuses to write through one
//! that leads out of it, so a file outside that tree still is the file its
//! path names. Read without that, the command blocked outright, with no
//! approval left to give it, while the same line with `git fetch` in front
//! reached review.

use super::compound::{split_unquoted, written_files};
use super::{command_pieces, SHELL_PREFIXES};
use crate::pretool::PathContext;
use std::path::{Component, Path, PathBuf};

/// Git commands that write files only below the root of the working tree they
/// run in. `clone`, `worktree`, `submodule`, `apply` and `am` can write
/// somewhere else, `bisect` can run a program and `mv` and `read-tree` are
/// rare enough to leave to the general rule.
const OWN_TREE: &[&str] = &[
    "checkout",
    "switch",
    "restore",
    "reset",
    "merge",
    "rebase",
    "cherry-pick",
    "revert",
    "pull",
    "stash",
];

/// `text` with the subcommand of every such Git command read as `status`,
/// when every file a redirect of the text writes lies outside every working
/// tree the text can be in. `None` when nothing changes or when that is not
/// settled: a file or a directory an expansion or a glob builds, a relative
/// file, a folder this scan does not find, a folder outside any repository,
/// or a setting that moves Git's working tree. Used only to read the shape of
/// the command; its owners come from the text as written.
pub(super) fn without_own_tree_writes(text: &str, context: PathContext<'_>) -> Option<String> {
    if !text.contains("git ") || !text.contains('>') || text.contains("<<") {
        return None;
    }
    let mut verbs = Vec::new();
    let mut folders = Vec::new();
    for piece in command_pieces(text) {
        let words: Vec<&str> = split_unquoted(piece, char::is_whitespace)?
            .into_iter()
            .filter(|word| !word.is_empty())
            .skip_while(|word| SHELL_PREFIXES.contains(word))
            .collect();
        // `X=1 cd /srv/app` and `"cd" /srv/app` enter the folder too.
        if words.iter().enumerate().any(|(index, word)| {
            let bare = word.replace(['"', '\'', '\\'], "");
            matches!(bare.as_str(), "cd" | "pushd" | "popd") && (index > 0 || bare != *word)
        }) {
            return None;
        }
        if runs_unread_text(&words) {
            return None;
        }
        match words.as_slice() {
            ["cd" | "pushd", folder] => folders.push(*folder),
            // Back to a folder the text was in already.
            ["popd"] => {}
            ["cd" | "pushd" | "popd", ..] => return None,
            // `git -C REPO config core.worktree` moves the tree as well.
            ["git", rest @ ..] if rest.contains(&"config") => return None,
            ["git", rest @ ..] => {
                if let Some(verb) = own_tree_verb(rest, &mut folders) {
                    verbs.push(verb);
                }
            }
            _ => {}
        }
    }
    if verbs.is_empty() || moves_the_tree(text) {
        return None;
    }
    let roots = roots(text, &folders, context)?;
    if !written_files(text)?
        .into_iter()
        .all(|target| stands_outside(target, &roots))
    {
        return None;
    }
    let mut read = String::with_capacity(text.len());
    let mut from = 0;
    for verb in verbs {
        let at = verb.as_ptr() as usize - text.as_ptr() as usize;
        read.push_str(&text[from..at]);
        read.push_str("status");
        from = at + verb.len();
    }
    read.push_str(&text[from..]);
    Some(read)
}

/// Whether a command sources a file or evaluates text, which can enter a
/// folder this scan does not see. Quoted and escaped names count, and so do
/// names behind an assignment or another shell word such as `command`.
fn runs_unread_text(words: &[&str]) -> bool {
    words
        .iter()
        .map(|word| word.replace(['"', '\'', '\\'], ""))
        .find(|word| !word.contains('=') && !SHELL_PREFIXES.contains(&word.as_str()))
        .is_some_and(|word| matches!(word.as_str(), "source" | "." | "eval"))
}

/// The subcommand of a Git command that writes only its own tree. A folder
/// `-C` names joins `folders`, and `-c` may set only what `sets_no_program`
/// lists: `core.hooksPath` or a filter runs a program that can leave a link
/// anywhere. No option after the subcommand moves the tree. `rebase` can run a
/// program between its steps, so its operands are read in full, and any other
/// option in front of the subcommand leaves the command to the general rule.
fn own_tree_verb<'a>(rest: &[&'a str], folders: &mut Vec<&'a str>) -> Option<&'a str> {
    let mut rest = rest;
    loop {
        match rest {
            ["-C", folder, after @ ..] => {
                folders.push(*folder);
                rest = after;
            }
            ["-c", setting, after @ ..] if sets_no_program(setting) => {
                rest = after;
            }
            ["--no-pager", after @ ..] => rest = after,
            _ => break,
        }
    }
    let (verb, operands) = rest.split_first()?;
    let runs_a_program = |word: &&str| {
        word.contains("--ext-diff")
            || signs(word)
            || *verb == "rebase"
                && (word.contains(['$', '`', '\\', '\'', '"', '{', '*', '?', '['])
                    || word.starts_with("--e")
                    || word.starts_with("--i")
                    || word.starts_with('-')
                        && !word.starts_with("--")
                        && word.contains(['x', 'i']))
    };
    (OWN_TREE.contains(verb) && !operands.iter().any(runs_a_program)).then_some(*verb)
}

/// Whether an option turns signing on, which runs the program `gpg.program`
/// names whatever `commit.gpgsign` says: `-S`, `-Skey`, `-nS`, `--gpg-sign`
/// and what Git reads as short for it.
fn signs(word: &str) -> bool {
    let word = word.replace(['"', '\'', '\\'], "");
    word.starts_with("--g")
        || word.starts_with('-') && !word.starts_with("--") && word.contains('S')
}

/// Whether a `-c` setting only names a person, a colour or a message.
fn sets_no_program(setting: &str) -> bool {
    let setting = setting.to_ascii_lowercase();
    // Turned on, signing runs the program `gpg.program` names.
    setting == "commit.gpgsign=false"
        || ["user.", "color.", "advice."]
            .iter()
            .any(|known| setting.starts_with(known))
}

/// Whether the text can point Git at another working tree, or at one an
/// ordinary walk up from the folder does not find, or runs text this scan
/// does not see as commands.
fn moves_the_tree(text: &str) -> bool {
    let text = text.to_ascii_lowercase();
    [
        "git_dir",
        "git_work_tree",
        "git_common_dir",
        "git_config",
        "--work-tree",
        "--git-dir",
        "worktree=",
        "git config",
        "include",
        "cdpath",
        "alias",
    ]
    .iter()
    .any(|word| text.contains(word))
        || has_word(&text, "eval")
}

fn has_word(text: &str, word: &str) -> bool {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || "_-./".contains(c)))
        .any(|found| found == word)
}

/// The canonical root of every working tree the text can be in: the folder
/// the hook names and each one the text enters or hands `-C`. A relative one
/// is read from every folder in front of it. One that leads up counts only as
/// the sole folder of a text without a loop, which could climb again.
fn roots(text: &str, folders: &[&str], context: PathContext<'_>) -> Option<Vec<PathBuf>> {
    let mut places = vec![PathBuf::from(context.cwd?)];
    // A loop or a function enters its folders again from where it ended.
    let again = has_word(text, "done") || text.contains("()") || has_word(text, "function");
    let mut round = 0;
    loop {
        let known = places.len();
        enter(text, folders, context, &mut places, round == 0)?;
        if !again || places.len() == known {
            break;
        }
        round += 1;
    }
    // A text that enters a folder first never runs Git in the hook's own, so
    // only that one may lie outside every repository.
    let mut roots = Vec::new();
    for (index, place) in places.iter().enumerate() {
        match root(place)? {
            Some(root) => roots.push(root),
            None if index == 0 && places.len() > 1 => {}
            None => return None,
        }
    }
    Some(roots)
}

/// Adds every folder of `folders` to `places`, read from each place so far.
/// The first pass also asks that each one is found.
fn enter(
    text: &str,
    folders: &[&str],
    context: PathContext<'_>,
    places: &mut Vec<PathBuf>,
    first: bool,
) -> Option<()> {
    for folder in folders {
        let found: Vec<PathBuf> = match folder.strip_prefix("~/") {
            Some(rest) if context.shell_home_matches => {
                vec![Path::new(context.home_dir?).join(plain(rest)?)]
            }
            Some(_) => return None,
            None => {
                let folder = Path::new(plain(folder)?);
                let climbs = folder
                    .components()
                    .any(|part| matches!(part, Component::ParentDir));
                if folder.is_relative()
                    && (!context.cdpath_unset
                        || climbs && (folders.len() > 1 || has_word(text, "done")))
                {
                    return None;
                }
                places.iter().map(|place| place.join(folder)).collect()
            }
        };
        let before = places.len();
        for place in found {
            if place.is_dir() && !places.contains(&place) {
                places.push(place);
            }
        }
        // A folder that is not there yet, or many of them, settles nothing.
        if first && places.len() == before && !places.iter().any(|place| place.ends_with(folder)) {
            return None;
        }
        if places.len() > MAX_PLACES {
            return None;
        }
    }
    Some(())
}

/// Folders read before the scan gives up.
const MAX_PLACES: usize = 16;

/// The canonical root of the working tree that holds `folder`: `Some(None)`
/// outside every repository, `None` when a repository is there and its
/// settings do not settle which tree it writes.
fn root(folder: &Path) -> Option<Option<PathBuf>> {
    let Ok(folder) = std::fs::canonicalize(folder) else {
        return Some(None);
    };
    let Some(root) = folder
        .ancestors()
        .find(|parent| std::fs::symlink_metadata(parent.join(".git")).is_ok())
    else {
        return Some(None);
    };
    keeps_its_tree(root).then(|| Some(root.to_path_buf()))
}

/// Whether the repository's own settings leave its working tree at `root`. A
/// saved `core.worktree` makes Git write somewhere else, and an included file
/// is not read here. A linked worktree or a submodule names its Git folder in
/// a `.git` file; a submodule sets `core.worktree` to the folder it stands in.
/// The settings a linked worktree shares are in the folder `commondir` names,
/// and Git reads a relative path in them from the worktree's own Git folder.
fn keeps_its_tree(root: &Path) -> bool {
    let git = root.join(".git");
    let folder = if git.is_dir() {
        git
    } else {
        let Some(named) = small_file(&git) else {
            return false;
        };
        let Some(named) = named.trim().strip_prefix("gitdir:") else {
            return false;
        };
        root.join(named.trim())
    };
    let named = folder.join("commondir");
    let common = if std::fs::symlink_metadata(&named).is_err() {
        folder.clone()
    } else {
        let Some(named) = small_file(&named) else {
            return false;
        };
        folder.join(named.trim())
    };
    [common.join("config"), folder.join("config.worktree")]
        .iter()
        .all(|file| {
            if std::fs::symlink_metadata(file).is_err() {
                return true;
            }
            small_file(file).is_some_and(|text| {
                text.trim_start_matches('\u{feff}')
                    .lines()
                    .all(|line| leaves_the_tree(line, &folder, root))
            })
        })
}

/// Whether one line of a Git settings file keeps the working tree at `root`.
fn leaves_the_tree(line: &str, folder: &Path, root: &Path) -> bool {
    let mut setting = line.trim();
    // A setting may stand on the line of its section heading.
    while setting.starts_with('[') {
        if setting.to_ascii_lowercase().starts_with("[include") {
            return false;
        }
        let Some(after) = after_heading(setting) else {
            return false;
        };
        setting = after.trim_start();
    }
    let end = setting
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
        .unwrap_or(setting.len());
    let (name, rest) = setting.split_at(end);
    !name.eq_ignore_ascii_case("worktree")
        || rest
            .trim_start()
            .strip_prefix('=')
            .and_then(setting_value)
            .and_then(|value| std::fs::canonicalize(folder.join(value)).ok())
            .is_some_and(|place| place == root)
}

/// What follows a section heading. A quoted subsection may hold a bracket.
fn after_heading(line: &str) -> Option<&str> {
    let mut quoted = false;
    let mut escaped = false;
    for (at, c) in line.char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' => escaped = true,
            '"' => quoted = !quoted,
            ']' if !quoted => return Some(&line[at + 1..]),
            _ => {}
        }
    }
    None
}

/// The value of a setting as Git reads it, without its quotes and a comment
/// after it. `None` for an escape, a line that goes on or an open quote.
fn setting_value(text: &str) -> Option<String> {
    let mut value = String::new();
    let mut kept = 0;
    let mut quoted = false;
    for c in text.trim_start().chars() {
        match c {
            '\\' => return None,
            '"' => quoted = !quoted,
            '#' | ';' if !quoted => break,
            _ => {
                value.push(c);
                if quoted || !c.is_whitespace() {
                    kept = value.len();
                }
            }
        }
    }
    value.truncate(kept);
    (!quoted).then_some(value)
}

/// The most a Git settings file may hold to be read here.
const MAX_SETTINGS: u64 = 4 * 1024 * 1024;

fn small_file(path: &Path) -> Option<String> {
    let size = std::fs::metadata(path)
        .ok()
        .filter(|found| found.is_file())?;
    (size.len() <= MAX_SETTINGS)
        .then(|| std::fs::read_to_string(path).ok())
        .flatten()
}

/// Whether a redirect target is an absolute literal path outside every root.
/// The part of the path that already exists is read through its links. A
/// target that is a link itself, dangling or not, names a file this path does
/// not show, and a link on the way to it must lead straight to its folder and
/// may not stand in a tree Git writes, which could point it elsewhere.
fn stands_outside(target: &str, roots: &[PathBuf]) -> bool {
    let Some(target) = plain(target).map(Path::new) else {
        return false;
    };
    if !target.is_absolute()
        || target
            .components()
            .any(|part| matches!(part, Component::ParentDir))
    {
        return false;
    }
    let is_link = |path: &Path| {
        std::fs::symlink_metadata(path).is_ok_and(|found| found.file_type().is_symlink())
    };
    let leads_straight = |link: &Path| {
        let place = std::fs::canonicalize(link).ok();
        let hop = link
            .parent()
            .and_then(|parent| std::fs::canonicalize(parent).ok())
            .zip(std::fs::read_link(link).ok())
            .map(|(parent, to)| parent.join(to));
        place.is_some() && place == hop
    };
    let stands_in_a_tree = |link: &Path| {
        link.parent()
            .and_then(|parent| std::fs::canonicalize(parent).ok())
            .is_none_or(|parent| roots.iter().any(|root| parent.starts_with(root)))
    };
    if is_link(target)
        || !target
            .ancestors()
            .skip(1)
            .all(|parent| !is_link(parent) || leads_straight(parent) && !stands_in_a_tree(parent))
    {
        return false;
    }
    let Some(place) = target
        .ancestors()
        .skip(1)
        .find_map(|parent| std::fs::canonicalize(parent).ok())
    else {
        return false;
    };
    !roots.iter().any(|root| place.starts_with(root))
}

/// The path a word spells with plain characters only, bare or in one pair of
/// double quotes.
fn plain(word: &str) -> Option<&str> {
    let word = word
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap_or(word);
    (!word.is_empty()
        && !word.starts_with(['-', '+', '~'])
        && word
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "/._-+,@:=".contains(c)))
    .then_some(word)
}

#[cfg(test)]
#[path = "native_command_unmodeled_tree_writes_tests.rs"]
mod tests;
