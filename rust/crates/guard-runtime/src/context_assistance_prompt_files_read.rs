//! Reads one project file for the walk and keeps what it matched, and then
//! the files Git's search found holding the prompt's code names that the walk
//! did not reach. A large project has more files than the walk visits, so a
//! named constant or test deep in it was never read.
use super::finish::{finish, holds_word};
use super::folder::covers;
use super::{
    named_as, wanted_file, Seen, Walk, MAX_DEPTH, MAX_FILE_BYTES, SKIPPED_DIRS, TEXT_EXTENSIONS,
};
use crate::context_assistance_engine::prose;
use crate::context_assistance_prompt_ignore::{extend, ignored, Chain};
use crate::context_assistance_prompt_words::quoted;
use crate::context_assistance_prompt_words::{in_path, spelled, whole_word};
use guard_secure_fs::{credential_directory_path, credential_named_path};
use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::time::SystemTime;

const MAX_SCANNED_BYTES: u64 = 12 * 1024 * 1024;
/// Files read from Git's search, at most.
const MAX_SEARCHED: usize = 16;
/// Paths kept per exact name, for a rename note to name the files it did not list.
const MAX_HELD_PATHS: usize = 24;

/// Files that name a project's own commands, a test run often among them.
/// The walk reads none of them: they have no extension it knows.
const TASK_FILES: [&str; 4] = ["makefile", "gnumakefile", "justfile", "rakefile"];
/// Words that say a project has tests, wherever its code or settings hold one.
const TEST_MENTIONS: [&str; 7] = [
    "test", "tests", "testing", "pytest", "unittest", "doctest", "spec",
];

/// Kinds of settings the walk does not search for the prompt's words, though one
/// can name a test run (`commands = pytest check.py` in a `tox.ini`).
const SETTINGS: [&str; 9] = [
    "cfg",
    "conf",
    "cron",
    "dockerfile",
    "example",
    "ini",
    "procfile",
    "properties",
    "service",
];
const MAX_SETTINGS_BYTES: usize = 64 * 1024;
/// Hidden files and folders that run a project's checks. The walk opens none.
const CHECK_RUNNERS: [&str; 8] = [
    ".circleci",
    ".github",
    ".gitlab-ci.yml",
    ".husky",
    ".mocharc.json",
    ".mocharc.yml",
    ".pre-commit-config.yaml",
    ".travis.yml",
];

/// Kinds of file the walk does not read and that hold no tests. Any other kind
/// it does not know (`t/basic.t`, a script without an extension) could.
const TESTLESS_KINDS: [&str; 32] = [
    "avif",
    "cfg",
    "conf",
    "cron",
    "db",
    "docx",
    "example",
    "gif",
    "gz",
    "ico",
    "ini",
    "jpeg",
    "jpg",
    "lock",
    "log",
    "map",
    "mod",
    "mp3",
    "mp4",
    "otf",
    "pdf",
    "png",
    "properties",
    "service",
    "sqlite",
    "sum",
    "ttf",
    "webp",
    "woff",
    "woff2",
    "xlsx",
    "zip",
];
const TESTLESS_FILES: [&str; 9] = [
    "authors",
    "codeowners",
    "copying",
    "dockerfile",
    "licence",
    "license",
    "notice",
    "procfile",
    "version",
];

/// What the walk has read so far.
pub(super) struct Reading<'a> {
    terms: &'a [String],
    phrases: &'a [String],
    named: &'a [String],
    seen: Vec<Seen>,
    files: usize,
    scanned: u64,
    pub(super) complete: bool,
    /// Whether a path or a text the walk came to speaks of tests.
    tested: bool,
    spelled_in: Vec<usize>,
    held: Vec<(String, usize)>,
    held_in: Vec<Vec<String>>,
    read: HashSet<String>,
    /// The folders the prompt says to work in, and per exact name and
    /// quoted phrase whether one of them holds it.
    folders: &'a [String],
    held_inside: Vec<bool>,
    quoted_inside: Vec<bool>,
    /// Files outside them, with the exact names each holds.
    outside: Vec<(Seen, Vec<usize>)>,
}

impl<'a> Reading<'a> {
    pub(super) fn new(
        terms: &'a [String],
        phrases: &'a [String],
        named: &'a [String],
        exact: &[String],
        folders: &'a [String],
    ) -> Self {
        let mut held: Vec<(String, usize)> = Vec::new();
        for word in exact.iter().filter(|word| !word.is_empty()) {
            if !held.iter().any(|(known, _)| known == word) {
                held.push((word.clone(), 0));
            }
        }
        Self {
            terms,
            phrases,
            named,
            seen: Vec::new(),
            files: 0,
            scanned: 0,
            complete: true,
            tested: false,
            spelled_in: vec![0; terms.len()],
            held_in: vec![Vec::new(); held.len()],
            held_inside: vec![false; held.len()],
            quoted_inside: vec![false; phrases.len()],
            outside: Vec::new(),
            folders,
            held,
            read: HashSet::new(),
        }
    }

    /// The walk's result; `stopped` when it ran out of time or visits.
    pub(super) fn finish(mut self, stopped: bool) -> Walk {
        // Code or text the prompt gives that its folder does not hold is elsewhere.
        // So is a file it names, unless the folder has one of that name.
        let named_inside: HashSet<usize> = self.seen.iter().filter_map(|s| s.named).collect();
        for (seen, holds) in std::mem::take(&mut self.outside) {
            let quotes =
                (seen.quoted.iter().zip(&self.quoted_inside)).any(|(q, inside)| *q && !inside);
            let names = holds.iter().any(|&name| !self.held_inside[name]);
            let named = (seen.named).is_some_and(|name| !named_inside.contains(&name));
            if named || quotes || names {
                self.seen.push(seen);
            }
        }
        let complete = self.complete && !stopped;
        let untested = complete && self.files > 0 && !self.tested;
        let counts = (self.spelled_in, (self.held, self.held_in), complete);
        Walk {
            untested,
            ..finish(self.seen, self.files, self.terms, self.phrases, counts)
        }
    }

    /// Notes a file or folder the walk came to, whether or not it reads it.
    pub(super) fn passed(&mut self, path: &Path, relative: &str, folder: bool) {
        let relative = relative.to_lowercase();
        let name = relative.rsplit('/').next().unwrap_or(&relative);
        self.tested = self.tested
            || speaks_of_tests(&relative)
            || TASK_FILES.contains(&name)
            || !folder && (!known_kind(name) || settings_may_run_tests(path, name));
    }

    /// Notes a hidden file or folder, which the walk leaves unopened.
    pub(super) fn hidden(&mut self, name: &str) {
        let name = name.to_lowercase();
        self.tested |= speaks_of_tests(&name) || CHECK_RUNNERS.contains(&name.as_str());
    }

    /// Reads the plain file at `path`, already checked to be one the walk may
    /// read, and keeps it when it matches the prompt.
    pub(super) fn file(&mut self, path: &Path, relative: String, metadata: Option<fs::Metadata>) {
        let size = metadata.as_ref().map_or(u64::MAX, fs::Metadata::len);
        if size == 0 || size > MAX_FILE_BYTES {
            self.complete &= size == 0;
            return;
        }
        self.files += 1;
        self.read.insert(relative.clone());
        let terms = self.terms;
        let in_path = in_path(&relative, terms);
        let mut text = None;
        self.complete &= self.scanned + size <= MAX_SCANNED_BYTES;
        if self.scanned + size <= MAX_SCANNED_BYTES {
            self.scanned += size;
            text = guard_secure_fs::read_bounded(path, MAX_FILE_BYTES as usize)
                .ok()
                .and_then(|read| String::from_utf8(read.bytes).ok());
            self.complete &= text.is_some();
        }
        // Read as written, as the rename list reads each file it lists.
        let text = text.unwrap_or_default();
        let inside = covers(self.folders, &relative);
        let mut names = Vec::new();
        for (at, ((word, count), paths)) in
            (self.held.iter_mut().zip(&mut self.held_in)).enumerate()
        {
            let holds = holds_word(&text, word);
            if holds {
                names.push(at);
                self.held_inside[at] |= inside;
            }
            *count += usize::from(holds);
            if holds && paths.len() < MAX_HELD_PATHS {
                paths.push(relative.clone());
            }
        }
        let text = text.to_lowercase();
        let hits: Vec<u8> = terms
            .iter()
            .map(|term| text.matches(term.as_str()).take(8).count() as u8)
            .collect();
        let code = !prose(path);
        // A document's words count only at the top, where a README says how to
        // run the tests. `>>>` is a Python doctest.
        self.tested = self.tested
            || (code || !relative.contains('/'))
                && (text.contains(">>> ")
                    || (TEST_MENTIONS.iter()).any(|word| whole_word(&text, word)));
        let whole: Vec<bool> = (terms.iter().zip(&hits))
            .map(|(term, &n)| code && n > 0 && whole_word(&text, term))
            .collect();
        for (count, holds) in self.spelled_in.iter_mut().zip(spelled(&text, terms, &hits)) {
            *count += usize::from(holds);
        }
        let quoted = quoted(&text, self.phrases);
        let named = named_as(&relative, self.named);
        if in_path.contains(&true)
            || hits.iter().any(|&n| n > 0)
            || quoted.contains(&true)
            || named.is_some()
        {
            let seen = Seen {
                relative,
                modified: (metadata.and_then(|m| m.modified().ok()))
                    .unwrap_or(SystemTime::UNIX_EPOCH),
                in_path,
                hits,
                whole,
                quoted,
                named,
            };
            if inside {
                for (known, holds) in self.quoted_inside.iter_mut().zip(&seen.quoted) {
                    *known |= holds;
                }
                self.seen.push(seen);
            } else {
                self.outside.push((seen, names));
            }
        }
    }

    /// Reads `searched`, project-relative paths from Git's search, that the
    /// walk did not read, at most [`MAX_SEARCHED`] of them. Each passes the walk's own checks on the way down:
    /// no hidden, skipped, ignored or credential folder, no link, not too
    /// deep, and a wanted, non-credential, unignored file.
    pub(super) fn searched(&mut self, root: &Path, rules: &Chain, searched: &[String]) {
        let mut left = MAX_SEARCHED;
        for relative in searched {
            if left == 0 {
                break;
            }
            if self.read.contains(relative.as_str()) {
                continue;
            }
            left -= 1;
            if let Some(metadata) = admitted(root, rules, relative) {
                self.file(&root.join(relative), relative.clone(), Some(metadata));
            }
        }
    }
}

fn admitted(root: &Path, rules: &Chain, relative: &str) -> Option<fs::Metadata> {
    let parts: Vec<&str> = relative.split('/').collect();
    let (name, folders) = parts.split_last()?;
    if folders.len() > MAX_DEPTH
        || parts
            .iter()
            .any(|part| part.is_empty() || part.starts_with('.') || part.contains('\\'))
    {
        return None;
    }
    let mut rules = rules.clone();
    let mut at = String::new();
    for folder in folders {
        at = if at.is_empty() {
            (*folder).to_owned()
        } else {
            format!("{at}/{folder}")
        };
        let kind = fs::symlink_metadata(root.join(&at)).ok()?.file_type();
        if !kind.is_dir()
            || SKIPPED_DIRS.contains(folder)
            || credential_directory_path(Path::new(&at))
            || ignored(&rules, &at, true)
        {
            return None;
        }
        rules = extend(rules, &root.join(&at).join(".gitignore"), &at).ok()?;
    }
    let metadata = fs::symlink_metadata(root.join(relative)).ok()?;
    (metadata.file_type().is_file()
        && wanted_file(name)
        && !credential_named_path(Path::new(relative))
        && !ignored(&rules, relative, false))
    .then_some(metadata)
}

fn speaks_of_tests(path: &str) -> bool {
    ["test", "spec"].iter().any(|word| path.contains(word))
}

/// Whether the settings file at `path` names a test run, or cannot be read to
/// tell. One named for credentials is left alone.
fn settings_may_run_tests(path: &Path, name: &str) -> bool {
    let kind = name.rsplit('.').next().unwrap_or(name);
    if !SETTINGS.contains(&kind) || credential_named_path(Path::new(name)) {
        return false;
    }
    let text = guard_secure_fs::read_bounded(path, MAX_SETTINGS_BYTES)
        .ok()
        .and_then(|read| String::from_utf8(read.bytes).ok());
    text.is_none_or(|text| {
        let text = text.to_lowercase();
        (TEST_MENTIONS.iter()).any(|word| whole_word(&text, word))
    })
}

/// Whether the walk reads files of this kind, or knows that they hold no tests.
fn known_kind(name: &str) -> bool {
    match Path::new(name).extension().and_then(|kind| kind.to_str()) {
        Some(kind) => TEXT_EXTENSIONS.contains(&kind) || TESTLESS_KINDS.contains(&kind),
        None => TESTLESS_FILES.contains(&name),
    }
}

#[cfg(test)]
#[path = "context_assistance_prompt_files_read_tests.rs"]
mod tests;
