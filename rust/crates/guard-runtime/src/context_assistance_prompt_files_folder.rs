//! The folder a prompt says to work in: "Work in the billing/ folder" or
//! "In packages/web/, fix the date label". A repository of several projects
//! has the prompt's words in all of them, and a match in another project sent
//! the agent code it was not asked about.
use super::{plain, TEST_DIRS};
use crate::context_assistance_prompt_words::test_file;
use std::fs;
use std::path::Path;

/// Words after a path that say it is a folder when no `/` ends it.
const FOLDER_WORDS: [&str; 6] = [
    "folder",
    "directory",
    "dir",
    "package",
    "project",
    "subfolder",
];
const INSIDE: [&str; 4] = ["in", "inside", "under", "within"];
/// Before `in`, what makes it the place to work rather than one mentioned,
/// as in "copy the helper in packages/core/".
const WORKING: [&str; 5] = ["work", "working", "stay", "staying", "only"];
/// Before "only", what makes it describe a thing.
const OWNING: [&str; 9] = [
    "the", "an", "its", "this", "that", "our", "my", "your", "their",
];
/// Before those, what makes it a place to leave alone.
const REFUSING: [&str; 6] = ["not", "don't", "dont", "never", "stop", "avoid"];
/// Folders whose work is about code kept elsewhere.
const ABOUT_OTHERS: [&str; 5] = ["doc", "docs", "documentation", "example", "examples"];
/// How many words before `in` are looked at.
const LEAD: usize = 3;
/// The longest sentence read for a place to work.
const MAX_SENTENCE_WORDS: usize = 60;

/// The folders `prompt` says to work in, relative to `root`, that exist
/// there. A folder is looked for from `cwd` first, where the prompt was
/// typed. Empty when it names none, or one whose files are about code
/// elsewhere, such as `tests/`, and for a rename, which reaches every use.
pub(crate) fn worked_in(prompt: &str, root: &Path, cwd: &Path) -> Vec<String> {
    if reaches_all(prompt) {
        return Vec::new();
    }
    let typed_in = fs::canonicalize(cwd).map(plain).ok();
    let below = (typed_in.as_deref())
        .and_then(|cwd| cwd.strip_prefix(root).ok())
        .map(|path| path.to_string_lossy().replace('\\', "/"))
        .unwrap_or_default();
    let mut folders: Vec<String> = Vec::new();
    for path in written(prompt) {
        let near = format!("{below}/{path}");
        let near = near.trim_start_matches('/');
        let Some(found) = [near, path.as_str()]
            .into_iter()
            .find(|at| folder(root, at))
        else {
            continue;
        };
        let elsewhere =
            |part: &str| test_folder(part) || ABOUT_OTHERS.contains(&&*part.to_lowercase());
        if found.split('/').any(elsewhere) {
            return Vec::new();
        }
        if !folders.iter().any(|known| known == found) {
            folders.push(found.to_owned());
        }
    }
    folders
}

/// Whether `prompt` asks for a rename or a change everywhere, and does not
/// refuse it, as in "do not rename anything".
fn reaches_all(prompt: &str) -> bool {
    let mut refused = false;
    prompt.split_whitespace().any(|word| {
        let reaches = !refused
            && (word.split(|c: char| !c.is_alphanumeric()))
                .any(|part| ["rename", "everywhere"].contains(&part.to_lowercase().as_str()));
        refused = REFUSING.contains(&bare(word).as_str()) && !word.ends_with(ends_clause);
        reaches
    })
}

fn ends_clause(c: char) -> bool {
    matches!(c, '.' | '!' | '?' | ':' | ';' | ',')
}

/// The paths written where a prompt gives the folder to work in.
fn written(prompt: &str) -> Vec<String> {
    let mut found = Vec::new();
    for line in prompt.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        for at in 0..words.len() {
            if !INSIDE.contains(&bare(words[at]).as_str()) || !place_to_work(&words[..at]) {
                continue;
            }
            let article =
                |word: &&str| matches!(bare(word).as_str(), "the" | "this" | "our" | "my");
            let next = at + 1 + usize::from(words.get(at + 1).is_some_and(article));
            let Some(path) = words.get(next) else {
                continue;
            };
            let marks: &[char] = &['`', '"', '\'', '(', ')', ',', ':', ';', '*'];
            let path = path
                .trim_start_matches(marks)
                .trim_end_matches(|c: char| c == '.' || marks.contains(&c));
            let said = (words.get(next + 1))
                .is_some_and(|word| FOLDER_WORDS.contains(&bare(word).as_str()));
            let name = path.trim_start_matches("./").trim_end_matches('/');
            if (path.ends_with('/') || said) && relative(name) {
                found.push(name.to_owned());
            }
        }
    }
    found
}

/// Whether `before`, the words up to an `in`, makes what follows the place
/// to work: nothing before it in its sentence, or "work", not refused.
///
/// A sentence longer than [`MAX_SENTENCE_WORDS`] names no place, so a long
/// prompt costs one short look back for each `in`.
fn place_to_work(before: &[&str]) -> bool {
    let ends = |word: &&str| word.ends_with(['.', '!', '?', ':', ';']);
    let start = before.len().saturating_sub(MAX_SENTENCE_WORDS);
    let before = &before[start..];
    let sentence = match before.iter().rposition(ends) {
        Some(at) => at + 1,
        None if start > 0 => return false,
        None => 0,
    };
    let said: Vec<String> = before[sentence..].iter().map(|word| bare(word)).collect();
    if said.iter().all(|word| word.is_empty()) {
        return true;
    }
    // "The only helper in" says which helper, not where to work.
    let describes =
        |at: usize| said[at] == "only" && at > 0 && OWNING.contains(&said[at - 1].as_str());
    (said.len().saturating_sub(LEAD)..said.len())
        .any(|at| WORKING.contains(&said[at].as_str()) && !describes(at))
        && !refused(&before[sentence..])
}

/// Whether a refusal in `said` reaches the "work" the path belongs to. One
/// whose own clause says what else is refused does not: "don't change the API,
/// work in" refuses the change. "Do not, whatever happens, work in" refuses
/// the work, and so does "do not start working, even briefly, in", whose
/// commas come after it. "Do not work on the API, work in" refuses only the
/// first "work": the last one opens a clause of its own.
fn refused(said: &[&str]) -> bool {
    let words: Vec<String> = said.iter().map(|word| bare(word)).collect();
    let working = |word: &String| WORKING.contains(&word.as_str());
    let verb = |word: &String| matches!(word.as_str(), "work" | "stay");
    let own_clause = (words.iter().rposition(verb)).filter(|&last| opens_clause(said, last));
    // The next "work" and the next comma after each word, read from the end.
    let (mut work, mut comma) = (None, None);
    for at in (0..said.len()).rev() {
        if working(&words[at]) {
            work = Some(at);
        }
        if said[at].ends_with(',') {
            comma = Some(at);
        }
        let other_work = work.is_some_and(|next| own_clause.is_some_and(|last| last > next));
        if REFUSING.contains(&words[at].as_str()) && !other_work {
            let before_work = comma.filter(|&next| work.is_some_and(|work| next < work));
            if before_work.is_none_or(|next| next - at < 2) {
                return true;
            }
        }
    }
    false
}

/// Whether the word at `at` starts a clause: a comma ends the word before it,
/// or the one before a lead such as "just".
fn opens_clause(said: &[&str], at: usize) -> bool {
    let lead = |word: &str| {
        matches!(
            word,
            "and" | "but" | "instead" | "just" | "only" | "please" | "then"
        )
    };
    match said[..at] {
        [.., word] if word.ends_with(',') => true,
        [.., word, last] => word.ends_with(',') && lead(&bare(last)),
        _ => false,
    }
}

fn test_folder(name: &str) -> bool {
    TEST_DIRS.contains(&&*name.to_lowercase())
}

fn bare(word: &str) -> String {
    word.trim_matches(|c: char| !(c.is_alphanumeric() || c == '\''))
        .to_lowercase()
        .replace('\u{2019}', "'")
}

/// A plain path below a folder: no root, drive, parent or hidden part.
fn relative(path: &str) -> bool {
    path.split('/').all(|part| {
        !part.is_empty()
            && !part.starts_with('.')
            && (part.chars()).all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | '@'))
    })
}

/// Whether `path` is a folder under `root`, with no link on the way.
fn folder(root: &Path, path: &str) -> bool {
    let mut at = root.to_path_buf();
    path.split('/').all(|part| {
        at.push(part);
        fs::symlink_metadata(&at).is_ok_and(|found| found.file_type().is_dir())
    })
}

/// Whether the file at `relative` is in one of `folders`, or is a test of
/// it: one in a test folder beside it or beside a folder around it, as
/// `tests/` at the root is for `src/billing`. All are when `folders` is empty.
pub(crate) fn covers(folders: &[String], relative: &str) -> bool {
    let under = |path: &str, folder: &str| {
        folder.is_empty()
            || (path.strip_prefix(folder))
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    };
    folders.is_empty()
        || folders.iter().any(|folder| under(relative, folder))
        || (test_file(relative) && {
            let parts: Vec<&str> = relative.split('/').collect();
            (parts.iter().position(|part| test_folder(part))).is_some_and(|at| {
                let around = parts[..at].join("/");
                folders.iter().any(|folder| under(folder, &around))
            })
        })
}

/// Whether the folder at `relative` is on the way to one of `folders`, or
/// inside one, so the walk reads it before the rest of the project.
pub(super) fn leads_to(folders: &[String], relative: &str) -> bool {
    folders.iter().any(|folder| {
        let (short, long) = if folder.len() < relative.len() {
            (folder.as_str(), relative)
        } else {
            (relative, folder.as_str())
        };
        (long.strip_prefix(short)).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    })
}

#[cfg(test)]
#[path = "context_assistance_prompt_files_folder_tests.rs"]
mod tests;
