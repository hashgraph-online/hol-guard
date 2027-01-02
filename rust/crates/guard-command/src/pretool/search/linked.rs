//! A recursive search that would print a credential through another name.
//!
//! The walks beside this module judge each entry by its name, and a hard link
//! gives a credential an ordinary one: with `src/notes.txt` linked to a
//! private key, `grep -rn . src` prints the key. A search that prints lines is
//! held when a file it reaches is a credential with more than one name.
//!
//! Nearly every credential has a single name. The set of the others is then
//! empty and no tree is walked, so an ordinary search pays only for reading
//! the credential stores once.

use super::{options, tree, ReadContext};
use crate::pretool::executable_basename;
use crate::pretool::search_pattern_clearance::PatternClearance;
use crate::shell_secret_read_links::LinkedCredentials;
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

/// The most entries one search reads below its roots. Past it the search
/// keeps its review: a credential here is known to have another name.
const MAX_ENTRIES: usize = 100_000;

/// Whether the files a wildcard names stay as they are until the search runs.
///
/// Another step may delete the match (`rm -rf tests/unit-a; rg . tests/unit-*`)
/// or change how the shell expands (`shopt -s nullglob`), so every other step
/// must be a plain reader, and nothing may run inside a word.
fn files_stay(model: &crate::CanonicalCommandV1, segment: &crate::CommandSegmentV1) -> bool {
    let text = &model.normalized_text;
    !["$(", "`", "<(", ">("]
        .iter()
        .any(|open| text.contains(open))
        && model
            .segments
            .iter()
            .filter(|other| other.span != segment.span)
            .all(super::grep::creates_nothing)
}

/// Whether the wildcards of a search always leave it a folder to read.
///
/// `operands` all hold one. A wildcard anywhere else, such as in the pattern,
/// may vanish and move a folder into its place, and one that names an option
/// may take the next word as its value. Quoting is not known here, so a quoted
/// one counts too. Braces are split into words before any of them is matched,
/// so a wildcard with one is never taken as sure.
fn wildcards_leave_a_folder(
    segment: &crate::CommandSegmentV1,
    operands: &[&str],
    context: ReadContext<'_>,
) -> bool {
    let wild = segment
        .arguments
        .iter()
        .filter(|argument| argument.contains(WILD))
        .count();
    wild == operands.len()
        && operands.iter().all(|operand| {
            !operand.contains('{') && !tree::glob_may_name_an_option(operand, context)
        })
        && operands
            .iter()
            .any(|operand| tree::glob_surely_matches(operand, context))
}

/// Options that take a value in a cluster of short ones, as `rg` and `grep`
/// spell them.
const RG_VALUES: &str = "ABCEMTdefgjmrt";
const GREP_VALUES: &str = "ABCDXdefm";

/// Characters the shell expands into file names.
const WILD: [char; 4] = ['*', '?', '[', '{'];

/// What the arguments say about the files a search opens and prints.
#[derive(Default)]
struct Reading<'a> {
    positionals: Vec<&'a str>,
    patterns: Vec<&'a str>,
    pattern_option: bool,
    /// `rg --files`: every operand is a path.
    listing: bool,
    /// The lines printed are not only those that match a pattern read here.
    prints_others: bool,
    names_only: bool,
    recursive: bool,
}

impl<'a> Reading<'a> {
    fn of(arguments: &'a [String], rg: bool) -> Self {
        let mut read = Self {
            recursive: rg,
            ..Self::default()
        };
        let mut words = arguments.iter().map(String::as_str);
        while let Some(word) = words.next() {
            if word == "--" {
                read.positionals.extend(words.by_ref());
                break;
            }
            if word.starts_with("--") {
                let (name, attached) = match word.split_once('=') {
                    Some((name, value)) => (name, Some(value)),
                    None => (word, None),
                };
                let role = if rg {
                    options::rg_value_role(name)
                } else {
                    options::grep_value_role(name)
                };
                let bare_color = !rg && matches!(name, "--color" | "--colour");
                let value = match attached {
                    None if role.is_some() && !bare_color => words.next(),
                    attached => attached,
                };
                read.long(name, value, rg);
                continue;
            }
            let Some(cluster) = word.strip_prefix('-').filter(|rest| !rest.is_empty()) else {
                read.positionals.push(word);
                continue;
            };
            let values = if rg { RG_VALUES } else { GREP_VALUES };
            for (at, option) in cluster.char_indices() {
                if !values.contains(option) {
                    read.flag(option, rg);
                    continue;
                }
                let attached = &cluster[at + option.len_utf8()..];
                let value = if attached.is_empty() {
                    words.next()
                } else {
                    Some(attached)
                };
                read.short_value(option, value, rg);
                break;
            }
        }
        if !read.pattern_option && !read.listing && !read.positionals.is_empty() {
            let pattern = read.positionals.remove(0);
            read.patterns.push(pattern);
        }
        read
    }

    fn long(&mut self, name: &str, value: Option<&'a str>, rg: bool) {
        match name {
            "--regexp" => self.short_value('e', value, rg),
            "--file" => self.short_value('f', value, rg),
            "--directories" => self.short_value('d', value, rg),
            "--recursive" | "--dereference-recursive" => self.recursive = true,
            "--invert-match" | "--passthru" | "--passthrough" => self.prints_others = true,
            "--files" if rg => {
                self.names_only = true;
                self.listing = true;
            }
            // The last output option decides: `-l --json` and
            // `--files --json` print the lines.
            "--json" | "--no-json" if rg => {
                self.names_only = false;
                self.listing = false;
            }
            "--files-with-matches"
            | "--files-without-match"
            | "--count"
            | "--count-matches"
            | "--quiet"
            | "--silent" => self.names_only = true,
            _ => {}
        }
    }

    fn flag(&mut self, option: char, rg: bool) {
        match option {
            'v' => self.prints_others = true,
            'l' | 'c' | 'q' => self.names_only = true,
            'L' if !rg => self.names_only = true,
            'r' | 'R' => self.recursive = true,
            _ => {}
        }
    }

    fn short_value(&mut self, option: char, value: Option<&'a str>, rg: bool) {
        match option {
            'e' => {
                self.pattern_option = true;
                self.patterns.extend(value);
            }
            'f' => {
                self.pattern_option = true;
                self.prints_others = true;
            }
            'd' if !rg => self.recursive |= !matches!(value, Some("read" | "skip")),
            _ => {}
        }
    }
}

/// Whether a `grep` or `rg` step that prints lines reaches a credential under
/// another name, or could not be read far enough to tell. One submission reads
/// a step several times, so the proof is remembered as the walks beside it are.
pub(in crate::pretool) fn prints_linked_credential(
    model: &crate::CanonicalCommandV1,
    segment: &crate::CommandSegmentV1,
    context: ReadContext<'_>,
) -> bool {
    let stay = files_stay(model, segment);
    let key = format!(
        "linked-proof\0{stay}\0{:?}\0{:?}\0{}\0{context:?}",
        segment.executable, segment.arguments, segment.pipeline_index
    );
    !super::walk_memo::memoized_proof(key, || !reads_linked_credential(segment, stay, context))
}

fn reads_linked_credential(
    segment: &crate::CommandSegmentV1,
    stay: bool,
    context: ReadContext<'_>,
) -> bool {
    let rg = segment.executable.as_deref().map(executable_basename) == Some("rg");
    let read = Reading::of(&segment.arguments, rg);
    if read.names_only {
        return false;
    }
    let mut operands = read.positionals.clone();
    if !read.recursive {
        // Without recursion `grep` opens only the files it is given. The read
        // review checks a file named in full; a wildcard is checked here.
        operands.retain(|operand| operand.contains(WILD));
        if operands.is_empty() {
            return false;
        }
    }
    if operands.is_empty() {
        // Downstream of a pipe `rg` reads its input instead of the folder.
        if rg && segment.pipeline_index > 0 {
            return false;
        }
        operands.push(".");
    }
    let clearance = (!read.prints_others)
        .then(|| PatternClearance::any(&read.patterns))
        .flatten();
    let home = context.home_dir.map(Path::new);
    let cwd = context.cwd.and_then(|cwd| std::fs::canonicalize(cwd).ok());
    // A shell may drop a wildcard that matches nothing, and a recursive search
    // left without a folder reads the current one. One that names an entry
    // under every shell's options stays a folder to read.
    if read.recursive
        && operands.iter().all(|operand| operand.contains(WILD))
        && !(stay && wildcards_leave_a_folder(segment, &operands, context))
    {
        operands.push(".");
    }
    // A wildcard is read as everything below its folder: shells differ in what
    // it matches, and only a search near a linked credential pays for that.
    // Filters such as `--include` and ignore files are not consulted either,
    // since one read wrongly here would let the credential through.
    operands
        .into_iter()
        .filter_map(|operand| root(operand, context))
        .any(|root| {
            let linked = credentials(&root, cwd.as_deref(), home);
            !linked.is_empty() && reaches(&root, &linked, clearance.as_ref())
        })
}

/// The credentials with a second name that a search below `root` could print.
/// One evaluation asks this for every search step and every reading of it, so
/// each place found to hold none is read once.
pub(in crate::pretool) fn credentials(
    root: &Path,
    cwd: Option<&Path>,
    home: Option<&Path>,
) -> LinkedCredentials {
    let mut found = home.map_or_else(LinkedCredentials::default, |home| {
        unless_none(format!("linked-home\0{home:?}"), || {
            LinkedCredentials::in_home(home)
        })
    });
    let project = LinkedCredentials::project(root, cwd, home);
    let key = format!("linked-project\0{home:?}\0{project:?}");
    found.merge(unless_none(key, || {
        LinkedCredentials::in_project(project, home, crate::secret_path_walk::is_ordinary)
    }));
    found
}

/// The longest one proof that no credential has a second name may take.
#[cfg(unix)]
const MAX_PROOF: std::time::Duration = std::time::Duration::from_millis(600);

/// Whether no credential of the home folder or of `cwd` has a second name,
/// so that no search there can print one under another name. The answer is
/// remembered either way: a place too large to finish once stays so for the
/// other readings of the submission.
#[cfg(unix)]
pub(in crate::pretool) fn no_second_names(cwd: &Path, home: Option<&Path>) -> bool {
    super::walk_memo::memoized_keyed(format!("no-second-names\0{home:?}\0{cwd:?}"), || {
        let longest = crate::pretool::search_scope_budget::submission_walk_stop()
            .map_or(MAX_PROOF, |stop| {
                MAX_PROOF.min(stop.saturating_duration_since(Instant::now()))
            });
        crate::shell_secret_read_links::no_credential_has_a_second_name(cwd, home, longest)
    })
}

/// What `read` finds, not reading again a place remembered to hold none.
fn unless_none(key: String, read: impl Fn() -> LinkedCredentials) -> LinkedCredentials {
    let none = super::walk_memo::memoized_keyed(key, || read().is_empty());
    if none {
        LinkedCredentials::default()
    } else {
        read()
    }
}

/// The file or folder an operand starts from, resolved. A wildcard starts
/// from the folder above its first wildcard part, also when an entry has that
/// very name: the shell names the other matches beside it.
fn root(operand: &str, context: ReadContext<'_>) -> Option<PathBuf> {
    let path = tree::expanded_operand(operand, context)?;
    if !operand.contains(WILD) {
        return std::fs::canonicalize(&path).ok();
    }
    let wild = |part: &Component<'_>| matches!(part, Component::Normal(name) if name.to_string_lossy().contains(WILD));
    let mut parts = path.components();
    let mut fixed: PathBuf = parts.by_ref().take_while(|part| !wild(part)).collect();
    // A step up behind the wildcard may leave the folder above it.
    for _ in parts.filter(|part| matches!(part, Component::ParentDir)) {
        fixed.push("..");
    }
    std::fs::canonicalize(fixed).ok()
}

fn reaches(root: &Path, linked: &LinkedCredentials, clearance: Option<&PatternClearance>) -> bool {
    let stop = crate::pretool::search_scope_budget::submission_walk_stop();
    let held = |path: &Path| {
        linked.hold(path) && !clearance.is_some_and(|clearance| clearance.clears(path))
    };
    if !root.is_dir() {
        return held(root);
    }
    let mut pending = vec![root.to_path_buf()];
    let mut linked_folders = std::collections::HashSet::new();
    let mut entries = 0_usize;
    while let Some(folder) = pending.pop() {
        // The search cannot open what this walk cannot.
        let Ok(listing) = std::fs::read_dir(&folder) else {
            continue;
        };
        for entry in listing.flatten() {
            entries += 1;
            if entries > MAX_ENTRIES || stop.is_some_and(|stop| Instant::now() >= stop) {
                return true;
            }
            match entry.file_type() {
                Ok(kind) if kind.is_dir() => pending.push(entry.path()),
                Ok(_) if held(&entry.path()) => return true,
                // A wildcard, `grep -R` and `rg -L` all open what a symbolic
                // link leads to; each folder reached by one is read once.
                Ok(kind) if kind.is_symlink() => {
                    if let Ok(target) = std::fs::canonicalize(entry.path()) {
                        if target.is_dir() && linked_folders.insert(target.clone()) {
                            pending.push(target);
                        }
                    }
                }
                _ => {}
            }
        }
    }
    false
}

#[cfg(test)]
#[cfg(unix)]
#[path = "linked_tests.rs"]
mod tests;
