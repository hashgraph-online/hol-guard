//! Which tracked files hold the names a prompt writes as code, from Git's own
//! search, and which tracked files are the ones the prompt names, from Git's
//! index, so the walk can read them. A large project has more files than the
//! walk visits in its time, and a constant, test or function named in the
//! prompt, or the very file it names, was often in a folder it never reached.
//!
//! Git runs as for the change lists: the trusted binary, offline, without
//! a pager, optional locks or a file monitor, and stopped at its deadline. A
//! search runs no filter or text conversion, and the walk still reads each
//! file it is given through its own checks.
use super::Git;
use crate::context_assistance_prompt_files::{named, walk_in, worked_in, Walk, WALK_BUDGET};
use crate::context_assistance_prompt_words::spellings;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Names searched for, at most; the earlier in the prompt the better.
const MAX_NAMES: usize = 4;
/// A name in more files than this places nothing: a common field or helper
/// says nothing about where the prompt's work is.
const MAX_HOLDING: usize = 8;
/// Names shorter than this are left to the walk.
const MIN_NAME: usize = 5;

/// The walk for `prompt`. While project context is on, Git searches for the
/// names it writes as code at the same time, for no longer than the walk
/// itself may take, and a walk that stops early then reads the files Git
/// found that it did not reach.
pub(crate) fn walk(
    home: &Path,
    (root, cwd): (&Path, &Path),
    prompt: &str,
    (words, quoted): (&[String], &[String]),
    budget: Duration,
    context_on: &dyn Fn() -> bool,
) -> Walk {
    let exact = spellings(prompt);
    let files = named(prompt);
    let until = Instant::now() + budget.min(WALK_BUDGET);
    let names = searched_names(&exact);
    let paths = listed_names(&files);
    let search = ((!names.is_empty() || !paths.is_empty()) && context_on())
        .then(|| {
            start(
                home.to_path_buf(),
                root.to_path_buf(),
                (names, paths),
                until,
            )
        })
        .flatten();
    let searched = || {
        search
            .as_ref()
            .map_or_else(Vec::new, |answers| collected(answers, until))
    };
    let folders = worked_in(prompt, root, cwd);
    let exact = (exact.as_slice(), &searched as &dyn Fn() -> Vec<String>);
    let walked = walk_in(&folders, root, words, quoted, &files, exact, budget);
    super::super::ending::found_no_tests(walked.untested);
    walked
}

/// Every answer that arrives by `until`, without repeats. Each lookup answers
/// on its own, so the files the prompt names still arrive when the search
/// for its code names runs late.
fn collected(answers: &mpsc::Receiver<Vec<String>>, until: Instant) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    loop {
        let wait = until.saturating_duration_since(Instant::now());
        let Ok(files) = answers.recv_timeout(wait) else {
            return found;
        };
        for file in files {
            if !found.contains(&file) {
                found.push(file);
            }
        }
    }
}

/// Starts the search on its own thread; an answer is dropped if late. The
/// files the prompt names are sent first, on their own: they are what it asks
/// about, and Git lists them from its index long before a search finishes.
fn start(
    home: PathBuf,
    root: PathBuf,
    (names, paths): (Vec<String>, Vec<String>),
    until: Instant,
) -> Option<mpsc::Receiver<Vec<String>>> {
    let (send, answer) = mpsc::channel();
    std::thread::Builder::new()
        .name("cigar-prompt-search".into())
        .spawn(move || {
            let named = tracked(&home, &root, &paths, until);
            if !named.is_empty() && send.send(named).is_err() {
                return;
            }
            let _ = send.send(holding(&home, &root, &names, until));
        })
        .ok()?;
    Some(answer)
}

/// The file names worth looking up in Git's index: plain path characters
/// only, so none reads as a pattern, and at most [`MAX_NAMES`] of them.
fn listed_names(files: &[String]) -> Vec<String> {
    let plain = |name: &String| {
        !name.starts_with(['-', '/'])
            && name.contains('.')
            && !name.contains("..")
            && (name.chars())
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/'))
    };
    let mut kept: Vec<String> = Vec::new();
    for name in files.iter().filter(|name| plain(name)) {
        if !kept.contains(name) && kept.len() < MAX_NAMES {
            kept.push(name.clone());
        }
    }
    kept
}

/// The tracked files under `root` that are the files `paths` name, as typed
/// or anywhere below the root (`sink_peel.rs` is `src/pretool/sink_peel.rs`),
/// for each name that at most [`MAX_HOLDING`] files answer, while `until`
/// lasts. Git reads its index, not the folders, so this is quick in a
/// project of any size.
fn tracked(home: &Path, root: &Path, paths: &[String], until: Instant) -> Vec<String> {
    if paths.is_empty() || Instant::now() >= until {
        return Vec::new();
    }
    let Some(git) = Git::find(root, home) else {
        return Vec::new();
    };
    let below: Vec<String> = paths.iter().map(|path| format!("*/{path}")).collect();
    let mut arguments = vec!["ls-files", "-z", "--"];
    for (path, deeper) in paths.iter().zip(&below) {
        arguments.extend([path.as_str(), deeper.as_str()]);
    }
    let Some(listed) = git.run(&arguments, until) else {
        return Vec::new();
    };
    let mut found: Vec<String> = Vec::new();
    for path in paths {
        let ending = format!("/{path}");
        let answers: Vec<&str> = (listed.split('\0'))
            .filter(|file| *file == path || file.ends_with(&ending))
            .collect();
        if answers.len() > MAX_HOLDING {
            continue;
        }
        for file in answers {
            if !found.iter().any(|known| known == file) {
                found.push(file.to_owned());
            }
        }
    }
    found
}

/// The names worth a search: written as one word, long enough, each once.
fn searched_names(exact: &[String]) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for name in exact {
        let word = (name.chars()).all(|c| c.is_alphanumeric() || matches!(c, '_' | '-'));
        if word
            && name.chars().count() >= MIN_NAME
            && !name.starts_with('-')
            && !names.contains(name)
            && names.len() < MAX_NAMES
        {
            names.push(name.clone());
        }
    }
    names
}

/// The tracked files under `root` that hold one of `names` as a whole word,
/// for each name held in at most [`MAX_HOLDING`] files, in the names' order,
/// while `until` lasts. Empty when `root` is not a Git work tree or no
/// trusted Git is found.
fn holding(home: &Path, root: &Path, names: &[String], until: Instant) -> Vec<String> {
    if names.is_empty() || Instant::now() >= until {
        return Vec::new();
    }
    let Some(git) = Git::find(root, home) else {
        return Vec::new();
    };
    // Only tracked files: no untracked or ignored file, no submodule, and no
    // search outside a repository even where configuration allows one. Each
    // match prints as `path NUL name`, with no line or column number even
    // where configuration asks for them, so one pass answers every name.
    let mut arguments = vec![
        "-c",
        "grep.fallbackToNoIndex=false",
        "grep",
        "-o",
        "-z",
        "-I",
        "-F",
        "-w",
        "--no-color",
        "--no-line-number",
        "--no-column",
        "--no-recurse-submodules",
    ];
    for name in names {
        arguments.extend(["-e", name.as_str()]);
    }
    arguments.push("--");
    let Some(listed) = git.run(&arguments, until) else {
        return Vec::new();
    };
    // A name is common once a ninth file holds it, and its other matches
    // are passed over.
    let mut holders: Vec<Vec<&str>> = vec![Vec::new(); names.len()];
    for line in listed.lines() {
        let Some((file, matched)) = line.split_once('\0') else {
            continue;
        };
        let Some(at) = names.iter().position(|name| name == matched) else {
            continue;
        };
        if holders[at].len() <= MAX_HOLDING && !holders[at].contains(&file) {
            holders[at].push(file);
        }
    }
    let mut found: Vec<String> = Vec::new();
    for files in holders
        .into_iter()
        .filter(|files| files.len() <= MAX_HOLDING)
    {
        for file in files {
            if !found.iter().any(|known| known == file) {
                found.push(file.to_owned());
            }
        }
    }
    found
}

#[cfg(all(test, unix))]
#[path = "context_assistance_prompt_changes_grep_tests.rs"]
mod tests;
