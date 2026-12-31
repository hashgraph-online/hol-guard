//! The file steps only the workspace sandbox runs: `mkdir`, `touch`, `cp`,
//! `mv`, and `echo` into one file.
//!
//! No program starts. The runtime carries each step out in the private copy,
//! and what it made is copied back with the rest of the list. Every path is a
//! plain relative word below the folder the step runs in, reached through no
//! link, and below no hidden name a tool reads as settings; any other spelling
//! keeps the review. So does a file with a second name, which may be one the
//! hook would stop.
use super::super::safe_writes::screens::regenerated_hidden_names;
use super::super::workspace_contained::entry::budget;
use super::remove::{git_name, linked};
use super::run_step::device_name;
use super::{operator, plain, print, python_resolved, word, Action, Chain, Link, Program, Token};
use crate::node_build_output::single_link_file;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// The most paths one step may name.
const MAX_PATHS: usize = 16;
/// The most entries a folder that is copied or moved may hold.
const MAX_TREE_ENTRIES: usize = 4096;

/// One step that changes files without starting a program. Every path is a
/// live one; the runtime finds its place in the copy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verb", rename_all = "lowercase")]
pub enum FileStep {
    /// `mkdir [-p] <folder> ...`.
    Mkdir { paths: Vec<PathBuf>, parents: bool },
    /// `touch <file> ...`, each a name that was not taken when the list was
    /// read: a new time on a file is not a change the copy carries back.
    Touch { paths: Vec<PathBuf> },
    /// `cp [-r] <from> ... <to>`. `folder` is set for a `/` after `to`.
    Copy {
        from: Vec<PathBuf>,
        to: PathBuf,
        recursive: bool,
        folder: bool,
    },
    /// `mv [-f] <from> ... <to>`.
    Move {
        from: Vec<PathBuf>,
        to: PathBuf,
        folder: bool,
    },
    /// `echo <words> > <file>`, or `>>`.
    Write {
        to: PathBuf,
        text: String,
        append: bool,
    },
}

impl FileStep {
    /// Whether every path the step can reach is one `allowed` answers for. A
    /// folder that is copied or moved is looked through, so a name the copy
    /// leaves out is never left behind in silence.
    pub fn fits(&self, allowed: &dyn Fn(&Path) -> bool) -> bool {
        match self {
            Self::Mkdir { paths, .. } | Self::Touch { paths } => {
                paths.iter().all(|path| allowed(path))
            }
            Self::Write { to, .. } => allowed(to),
            Self::Copy { from, to, .. } | Self::Move { from, to, .. } => {
                allowed(to)
                    && from.iter().all(|path| {
                        // `to` may be a folder when the step runs.
                        path.file_name().is_some_and(|name| allowed(&to.join(name)))
                            && allowed(path)
                            && whole_tree(path, allowed)
                    })
            }
        }
    }

    /// The places the step writes.
    fn written(&self) -> Vec<PathBuf> {
        match self {
            Self::Mkdir { .. } => Vec::new(),
            Self::Touch { paths } => paths.clone(),
            Self::Write { to, .. } => vec![to.clone()],
            // `to` may be a folder, and then anything below it may be new.
            Self::Copy { to, .. } => vec![to.clone()],
            Self::Move { from, to, .. } => {
                let mut paths = from.clone();
                paths.push(to.clone());
                paths
            }
        }
    }
}

/// The file step `tokens` spell, or `None` for any other step or spelling.
pub(super) fn step(tokens: &[Token], current: &Path, root: &Path) -> Option<FileStep> {
    match word(tokens.first()?) {
        "echo" => echo(tokens, current, root),
        "mkdir" | "touch" | "cp" | "mv" => entries(tokens, current, root),
        _ => None,
    }
}

/// `mkdir`, `touch`, `cp` or `mv`.
fn entries(tokens: &[Token], current: &Path, root: &Path) -> Option<FileStep> {
    let (verb, rest) = tokens.split_first()?;
    if rest.iter().any(|token| token.1) {
        return None;
    }
    let count = rest.iter().take_while(|token| token.0.starts_with('-'));
    let (options, operands) = rest.split_at(count.count());
    if operands.is_empty() || operands.len() > MAX_PATHS {
        return None;
    }
    let options: Vec<&str> = options.iter().map(word).collect();
    let paths = |operands: &[Token]| {
        operands
            .iter()
            .map(|operand| inside(&operand.0, current, root))
            .collect::<Option<Vec<_>>>()
    };
    let sources = || {
        let (to, from) = operands.split_last()?;
        let folder = to.0.ends_with('/');
        let to = inside(to.0.strip_suffix('/').unwrap_or(&to.0), current, root)?;
        let from = paths(from)?;
        // Only the letter case would change, which the copy does not carry.
        let folded = |path: &Path| path.to_string_lossy().to_lowercase();
        let same = from.iter().any(|path| folded(path) == folded(&to));
        (!from.is_empty() && !same).then_some((from, to, folder))
    };
    match (word(verb), options.as_slice()) {
        ("mkdir", [] | ["-p"]) => {
            let paths = operands.iter().map(|operand| {
                let folder = operand.0.strip_suffix('/').unwrap_or(&operand.0);
                inside(folder, current, root)
            });
            Some(FileStep::Mkdir {
                paths: paths.collect::<Option<_>>()?,
                parents: !options.is_empty(),
            })
        }
        ("touch", []) => paths(operands)
            .filter(|paths| {
                let taken = |path: &PathBuf| std::fs::symlink_metadata(path).is_ok();
                !paths.iter().any(taken)
            })
            .map(|paths| FileStep::Touch { paths }),
        ("cp", [] | ["-r" | "-R"]) => {
            let (from, to, folder) = sources()?;
            Some(FileStep::Copy {
                from,
                to,
                recursive: !options.is_empty(),
                folder,
            })
        }
        ("mv", [] | ["-f"]) => {
            let (from, to, folder) = sources()?;
            Some(FileStep::Move { from, to, folder })
        }
        _ => None,
    }
}

/// `echo <words> > <file>` or `>>`.
fn echo(tokens: &[Token], current: &Path, root: &Path) -> Option<FileStep> {
    let [words @ .., sign, target] = tokens else {
        return None;
    };
    let append = appends(sign, target)?;
    if super::status::named(tokens) {
        return None;
    }
    let text = print(words)?;
    Some(FileStep::Write {
        to: inside(&target.0, current, root)?,
        text,
        append,
    })
}

fn appends(sign: &Token, target: &Token) -> Option<bool> {
    let append = match operator(sign)? {
        ">" => false,
        ">>" => true,
        _ => return None,
    };
    (!target.1).then_some(append)
}

/// The entry `operand` names below `current`, spelled the way the root is.
///
/// What is there already is read through no link, is the only name of its
/// file, and every folder on the way is a folder. What is not there may be made
/// by an earlier step.
fn inside(operand: &str, current: &Path, root: &Path) -> Option<PathBuf> {
    let operand = operand.strip_prefix("./").unwrap_or(operand);
    if !plain(operand)
        || operand.starts_with('-')
        || operand.contains([':', '%'])
        || !current.starts_with(root)
    {
        return None;
    }
    let below = current.strip_prefix(root).ok()?;
    if below.iter().any(|name| hidden(&name.to_string_lossy())) {
        return None;
    }
    let names: Vec<&str> = operand.split('/').collect();
    let mut place = current.to_path_buf();
    let mut spelled = python_resolved(current, current.to_path_buf());
    for (index, name) in names.iter().enumerate() {
        // Windows drops a dot at the end, so `a.` names another entry.
        if name.is_empty() || name.ends_with('.') || device_name(name) || hidden(name) {
            return None;
        }
        place.push(name);
        spelled.push(name);
        if let Ok(found) = std::fs::symlink_metadata(&place) {
            if linked(&found)
                || (index + 1 < names.len() && !found.is_dir())
                || !single_link_file(&place, &found)
                || !stored_as(&place, name)
            {
                return None;
            }
        }
    }
    Some(spelled)
}

/// Whether the entry at `place` is stored as `name` but for its letter case. A
/// short 8.3 name leads to an entry here that the copy knows by another name.
fn stored_as(place: &Path, name: &str) -> bool {
    std::fs::canonicalize(place).is_ok_and(|stored| {
        stored
            .file_name()
            .is_some_and(|stored| stored.eq_ignore_ascii_case(name))
    })
}

/// Whether a tool may act on what `name` holds without being asked: Git's own
/// data, a harness's settings, an editor's tasks. Scratch and build output a
/// tool makes again is not.
fn hidden(name: &str) -> bool {
    git_name(name.as_ref()) || !regenerated_hidden_names(None, Path::new(name))
}

/// Whether nothing below `path` is a link, a file with a second name, a
/// [`hidden`] name or one `allowed` refuses, within a bounded walk. A path that
/// is not there holds nothing. A walk that outlasts the hook's time is refused.
fn whole_tree(path: &Path, allowed: &dyn Fn(&Path) -> bool) -> bool {
    let Ok(found) = std::fs::symlink_metadata(path) else {
        return true;
    };
    if linked(&found) || !single_link_file(path, &found) {
        return false;
    }
    let mut pending: Vec<PathBuf> = found
        .is_dir()
        .then(|| path.to_path_buf())
        .into_iter()
        .collect();
    let mut seen = 0usize;
    while let Some(folder) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&folder) else {
            return false;
        };
        for entry in entries {
            seen += 1;
            let Ok(entry) = entry else {
                return false;
            };
            let child = entry.path();
            let Ok(found) = std::fs::symlink_metadata(&child) else {
                return false;
            };
            if seen > MAX_TREE_ENTRIES
                || budget::spent()
                || hidden(&entry.file_name().to_string_lossy())
                || linked(&found)
                || !single_link_file(&child, &found)
                || !allowed(&child)
            {
                return false;
            }
            if found.is_dir() {
                pending.push(child);
            }
        }
    }
    true
}

/// The file `> operand` names in a folder that is not there yet, read as a
/// path a file step makes. [`saves_without_folder`] asks for that step.
pub(super) fn save_in_new_folder(operand: &str, current: &Path, root: &Path) -> Option<PathBuf> {
    inside(operand, current, root).filter(|file| file.parent().is_some_and(absent))
}

/// Whether a run saves into a folder that is not there when it starts: one no
/// earlier `mkdir` of the list makes, or one the list took away before. The
/// shell would not start that program at all.
pub(super) fn saves_without_folder(chain: &Chain) -> bool {
    let mut changes = Folders::default();
    for step in &chain.steps {
        if step.link == Link::Then {
            changes.run_either_way();
        }
        match &step.action {
            Action::Files(FileStep::Mkdir { paths, parents }) => {
                for path in paths {
                    changes.make(path, *parents, step.link == Link::And);
                }
            }
            Action::Files(FileStep::Move { from: paths, .. })
            // `rm` without `-r` leaves a folder where it is.
            | Action::Remove {
                paths,
                recursive: true,
                ..
            } => changes.take_away(paths),
            Action::Files(FileStep::Touch { paths }) => {
                paths.iter().for_each(|path| changes.occupy(path));
            }
            Action::Files(
                FileStep::Write { to, .. } | FileStep::Copy { to, folder: false, .. },
            ) => changes.occupy(to),
            Action::Run(run) if !run.scratch_log => {
                let Some(file) = &run.redirect else {
                    continue;
                };
                if file.parent().is_some_and(|folder| !changes.hold(folder)) {
                    return true;
                }
                changes.occupy(file);
            }
            _ => {}
        }
    }
    false
}

/// The folders a list makes (`true`) and takes away (`false`), in order.
#[derive(Default)]
struct Folders {
    changes: Vec<(String, bool)>,
    /// Folders made only if the steps before an `&&` succeeded. A step after
    /// `;` runs either way, so it cannot count on them.
    supposed: Vec<usize>,
    /// Names a step may have made a file of. No folder is counted on there or
    /// below, even once the file is removed.
    files: Vec<String>,
}

impl Folders {
    fn make(&mut self, path: &Path, parents: bool, supposed: bool) {
        if path.ancestors().any(|folder| self.is_file(folder)) {
            return;
        }
        let before = self.changes.len();
        if parents {
            self.changes
                .extend(path.ancestors().map(|folder| (folded(folder), true)));
        } else if path.parent().is_some_and(|parent| self.hold(parent)) {
            self.changes.push((folded(path), true));
        }
        if supposed {
            self.supposed.extend(before..self.changes.len());
        }
    }

    /// Notes a step that makes a file of `path`, unless a folder is there.
    fn occupy(&mut self, path: &Path) {
        if !self.hold(path) {
            self.files.push(folded(path));
        }
    }

    fn is_file(&self, path: &Path) -> bool {
        self.files.contains(&folded(path)) || (!absent(path) && !path.is_dir())
    }

    fn take_away(&mut self, paths: &[PathBuf]) {
        self.changes
            .extend(paths.iter().map(|path| (folded(path), false)));
    }

    /// Forgets the folders a step after `;` cannot count on.
    fn run_either_way(&mut self) {
        for index in self.supposed.drain(..).rev() {
            self.changes.remove(index);
        }
    }

    /// Whether `folder` is there after these changes.
    fn hold(&self, folder: &Path) -> bool {
        let name = folded(folder);
        let last = self.changes.iter().rev().find(|(path, made)| {
            name.strip_prefix(path.as_str())
                .is_some_and(|rest| rest.is_empty() || (!made && rest.starts_with('/')))
        });
        last.map_or_else(|| folder.is_dir(), |(_, made)| *made)
    }
}

/// A path as Windows compares names.
fn folded(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/").to_lowercase()
}

fn absent(folder: &Path) -> bool {
    std::fs::symlink_metadata(folder)
        .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
}

/// Whether a run starts a script an earlier file step wrote. The hook judged
/// the file that was there, so such a list keeps its review.
pub(super) fn starts_what_it_wrote(chain: &Chain) -> bool {
    let mut written: Vec<String> = Vec::new();
    for step in &chain.steps {
        match &step.action {
            Action::Files(files) => {
                written.extend(files.written().iter().map(|path| folded(path)));
            }
            Action::Run(run) => {
                let script = match &run.program {
                    Program::PythonScript { script, .. } => run.cwd.join(script),
                    // It imports whatever test files are there.
                    Program::PythonModule { .. } if !written.is_empty() => return true,
                    _ => continue,
                };
                // A script path with a `.` part is not read at all; compare the
                // real path too, so another name of the same file counts.
                let mut names = vec![folded(&script.components().collect::<PathBuf>())];
                names.extend(script.canonicalize().ok().map(|path| folded(&path)));
                let below = |path: &String| {
                    names.iter().any(|name| {
                        name.strip_prefix(path.as_str())
                            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
                    })
                };
                if written.iter().any(below) {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

#[cfg(test)]
#[path = "windows_workspace_files_tests.rs"]
mod tests;
