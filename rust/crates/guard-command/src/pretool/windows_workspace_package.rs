//! `pnpm` and `bun` runs aimed at one workspace project with `--filter`.
//!
//! macOS and Linux hand such a command to the manager inside the shell
//! sandbox. Windows has no shell and no manager in its sandbox, so the
//! planner does what the manager does before it starts anything: it reads
//! which projects the workspace declares, picks the ones the selector names,
//! and then plans only what is certain.
//!
//! - A selector that names no project of this workspace leaves the manager
//!   nothing to run, so the step only reports that. Nothing starts.
//! - `pnpm --filter <project> exec <tool> ...` and `pnpm --filter <project>
//!   run <script> ...` run the project's own installed tool entry under Node
//!   in the project's directory, the same run `npx <tool>` plans. A script
//!   is read only when it is one local tool and its words, with no shell
//!   syntax and no `pre` or `post` script around it.
//!
//! Everything else keeps its review: selectors that fan out (`...`, `^`, `!`,
//! globs, Git ranges), a selector that more than one project answers to or
//! that only matches once a scope is added, a workspace file this reader does
//! not understand, a project whose manifest does not parse, and every other
//! manager verb.
use super::run_step::{bare, local_bin_entry, relative_argument};
use super::{plain, Action, Program, Run, Stderr};
use crate::pretool::sink_peel::{operator, python_resolved, Token};
use std::path::{Component, Path, PathBuf};

/// The largest manifest or workspace file read.
const MAX_FILE_BYTES: u64 = 1 << 20;

/// The action a manager run with one `--filter` is planned as, or `None`.
pub(super) fn filtered_run(tokens: &[Token], current: &Path, root: &Path) -> Option<Action> {
    if tokens
        .iter()
        .any(|token| operator(token).is_some() || token.1)
    {
        return None;
    }
    let words: Vec<&str> = tokens.iter().map(|token| token.0.as_str()).collect();
    if !words.iter().all(|word| plain(word)) {
        return None;
    }
    let (first, rest) = words.split_first()?;
    let manager = if bare(first, "pnpm") {
        Manager::Pnpm
    } else if bare(first, "bun") {
        Manager::Bun
    } else {
        return None;
    };
    let (selector, verb) = selector(rest)?;
    // Another option after the selector (a second `--filter`, `-w`) changes
    // which projects the verb reaches.
    if verb.first()?.starts_with('-') {
        return None;
    }
    // Only the verbs that start a project's own tool or script are read. Any
    // other verb (`install`, `add`, `dlx`, `x`, `publish`) may fetch a package
    // whether or not a project matches, so it is never reported as a no-op.
    let known = match manager {
        Manager::Pnpm => matches!(verb, ["exec", _, ..] | ["run", _, ..]),
        Manager::Bun => matches!(verb, ["test", ..] | ["run", _, ..]),
    };
    if !known {
        return None;
    }
    let selector = Selector::read(selector)?;
    let projects = projects(manager, current, root)?;
    let matched = selector.matches(&projects, current, root)?;
    match matched.as_slice() {
        [] => Some(Action::Print {
            text: format!(
                "HOL Guard: no project of this workspace matches the filter {}, so {} had nothing to run.\n",
                selector.text,
                manager.name(),
            ),
        }),
        [project] if manager == Manager::Pnpm => project_run(verb, project, root),
        _ => None,
    }
}

/// The status npm ends with when it cannot read the manifest a script
/// would come from (`ENOENT`).
const NPM_NO_MANIFEST_STATUS: i32 = 254;

/// `npm run <script>` from a directory where npm finds no manifest, planned as
/// the failure npm reports, or `None` for every other shape.
///
/// npm reads a script from the manifest of its local prefix: the nearest
/// directory, from the run's directory up, that holds a `package.json` or a
/// `node_modules` folder. When that directory is inside the root and holds a
/// `node_modules` folder but no `package.json`, npm stops there with
/// `ENOENT` and runs nothing, whatever the script is called. Only that case is
/// read. A prefix with a manifest, an `.npmrc` that could move the prefix, or
/// no prefix inside the root (npm would keep looking above it) is not.
pub(super) fn npm_without_manifest(
    tokens: &[Token],
    current: &Path,
    root: &Path,
) -> Option<Action> {
    if tokens
        .iter()
        .any(|token| operator(token).is_some() || token.1)
    {
        return None;
    }
    let words: Vec<&str> = tokens.iter().map(|token| token.0.as_str()).collect();
    let [first, "run", script] = words.as_slice() else {
        return None;
    };
    if !bare(first, "npm") || !plain(script) || script.starts_with('-') {
        return None;
    }
    let prefix = current
        .ancestors()
        .take_while(|directory| directory.starts_with(root))
        .find(|directory| {
            directory.join("package.json").symlink_metadata().is_ok()
                || directory.join("node_modules").symlink_metadata().is_ok()
        })?;
    if prefix.join("package.json").symlink_metadata().is_ok()
        || prefix.join(".npmrc").symlink_metadata().is_ok()
        || !std::fs::metadata(prefix.join("node_modules")).is_ok_and(|entry| entry.is_dir())
    {
        return None;
    }
    Some(Action::Fail {
        text: format!(
            "HOL Guard: npm found no package.json in {}, so npm run {script} had no script to run (npm error code ENOENT).\n",
            python_resolved(prefix, prefix.to_path_buf()).display(),
        ),
        status: NPM_NO_MANIFEST_STATUS,
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Manager {
    Pnpm,
    Bun,
}

impl Manager {
    fn name(self) -> &'static str {
        match self {
            Manager::Pnpm => "pnpm",
            Manager::Bun => "bun",
        }
    }
}

/// The one `--filter` value in front of the verb, and the words from the verb
/// on. The selector is the manager's own first option, so no other option
/// reads in between.
fn selector<'a>(words: &'a [&'a str]) -> Option<(&'a str, &'a [&'a str])> {
    match words {
        [flag, value, verb @ ..] if matches!(*flag, "--filter" | "-F") => {
            (!verb.is_empty()).then_some((*value, verb))
        }
        [joined, verb @ ..] if joined.starts_with("--filter=") => {
            (!verb.is_empty()).then_some((&joined["--filter=".len()..], verb))
        }
        _ => None,
    }
}

enum Kind {
    Name,
    Directory,
}

struct Selector<'a> {
    kind: Kind,
    text: &'a str,
}

impl<'a> Selector<'a> {
    /// A plain package name or a `./` or `../` directory. Any selector that
    /// fans out or filters further is not read.
    fn read(text: &'a str) -> Option<Self> {
        if text.is_empty()
            || text.contains("...")
            || text.starts_with(['!', '-', '~'])
            || text.contains(['*', '?', '[', ']', '{', '}', '^', '\\', '\''])
            || text.contains("//")
        {
            return None;
        }
        let directory = text == "." || text.starts_with("./") || text.starts_with("../");
        if directory {
            return Some(Self {
                kind: Kind::Directory,
                text,
            });
        }
        let name = text.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'@' | b'/')
        }) && !text.starts_with(['.', '/'])
            && (!text.starts_with('@') || text.matches('/').count() == 1)
            && (text.starts_with('@') || !text.contains('/'));
        name.then_some(Self {
            kind: Kind::Name,
            text,
        })
    }

    /// The projects the selector names. `None` when the answer is not certain:
    /// a name that would match once a scope is added, or a directory outside
    /// the root.
    fn matches(&self, projects: &[Project], current: &Path, root: &Path) -> Option<Vec<Project>> {
        match self.kind {
            Kind::Name => {
                let scoped = format!("/{}", self.text);
                let mut found = Vec::new();
                for project in projects {
                    match project.name.as_deref() {
                        Some(name) if name == self.text => found.push(project.clone()),
                        Some(name) if name.ends_with(&scoped) => return None,
                        _ => {}
                    }
                }
                Some(found)
            }
            Kind::Directory => {
                let named = std::fs::canonicalize(current.join(self.text)).ok();
                match named {
                    Some(named) if !named.starts_with(root) => None,
                    Some(named) => Some(
                        projects
                            .iter()
                            .filter(|project| project.directory == named)
                            .cloned()
                            .collect(),
                    ),
                    None => {
                        // A directory that is not there is no project, but only
                        // a spelling that stays inside the root says so.
                        lexical_inside(current, self.text, root).then(Vec::new)
                    }
                }
            }
        }
    }
}

/// Whether `current` joined with `relative`, with `.` and `..` read lexically,
/// stays inside `root`.
fn lexical_inside(current: &Path, relative: &str, root: &Path) -> bool {
    let mut resolved = current.to_path_buf();
    for component in Path::new(relative).components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !resolved.pop() {
                    return false;
                }
            }
            Component::Normal(part) => resolved.push(part),
            _ => return false,
        }
    }
    resolved.starts_with(root)
}

#[derive(Clone)]
struct Project {
    directory: PathBuf,
    name: Option<String>,
    manifest: serde_json::Value,
}

fn read_manifest(directory: &Path) -> Option<Option<serde_json::Value>> {
    let path = directory.join("package.json");
    match std::fs::symlink_metadata(&path) {
        Ok(meta) if meta.is_file() && meta.len() <= MAX_FILE_BYTES => {
            serde_json::from_str(&std::fs::read_to_string(&path).ok()?)
                .ok()
                .map(Some)
        }
        Ok(_) => None,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Some(None),
        Err(_) => None,
    }
}

/// The projects the workspace holds, as the manager lists them: the root and
/// each directory a declared pattern names that has a manifest. `None` when
/// the declaration is not one this reader understands.
fn projects(manager: Manager, current: &Path, root: &Path) -> Option<Vec<Project>> {
    let mut base = current.to_path_buf();
    loop {
        let patterns = declared_patterns(manager, &base)?;
        if let Some(patterns) = patterns {
            return expand(&base, &patterns, root);
        }
        if base == root || !base.pop() || !base.starts_with(root) {
            break;
        }
    }
    // No workspace is declared inside the root. pnpm then treats the working
    // directory's own package as the only project; Bun with a manifest and no
    // declaration is not read.
    match manager {
        Manager::Pnpm => expand(current, &[], root),
        Manager::Bun => {
            let mut directory = current.to_path_buf();
            loop {
                // A manifest here declares no workspace, and what Bun does
                // with it is not read.
                if read_manifest(&directory)?.is_some() {
                    return None;
                }
                if directory == root || !directory.pop() || !directory.starts_with(root) {
                    return Some(Vec::new());
                }
            }
        }
    }
}

/// The patterns the workspace declared in `base`: `Some(None)` when it
/// declares nothing, `None` when what it declares is not understood.
fn declared_patterns(manager: Manager, base: &Path) -> Option<Option<Vec<String>>> {
    match manager {
        Manager::Pnpm => {
            let path = base.join("pnpm-workspace.yaml");
            match std::fs::symlink_metadata(&path) {
                Ok(meta) if meta.is_file() && meta.len() <= MAX_FILE_BYTES => {
                    let text = std::fs::read_to_string(&path).ok()?;
                    Some(Some(yaml_packages(&text)?))
                }
                Ok(_) => None,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Some(None),
                Err(_) => None,
            }
        }
        Manager::Bun => {
            let Some(manifest) = read_manifest(base)? else {
                return Some(None);
            };
            let declared = match manifest.get("workspaces") {
                None => return Some(None),
                Some(serde_json::Value::Array(list)) => list,
                Some(serde_json::Value::Object(map)) => match map.get("packages") {
                    Some(serde_json::Value::Array(list)) => list,
                    _ => return None,
                },
                Some(_) => return None,
            };
            declared
                .iter()
                .map(|item| item.as_str().map(str::to_owned))
                .collect::<Option<Vec<_>>>()
                .map(Some)
        }
    }
}

/// The list under `packages:` in a workspace file made of that one key and
/// plain `- pattern` lines, comments and blank lines. Any other key or shape
/// is not read.
fn yaml_packages(text: &str) -> Option<Vec<String>> {
    let mut patterns = Vec::new();
    let mut inside = false;
    let mut seen = false;
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or_default().trim_end();
        if line.trim().is_empty() {
            continue;
        }
        if line.trim() == "packages:" && !line.starts_with(char::is_whitespace) {
            if seen {
                return None;
            }
            seen = true;
            inside = true;
            continue;
        }
        let item = line.trim_start().strip_prefix("- ")?;
        if !inside {
            return None;
        }
        let item = item.trim();
        let item = item
            .strip_prefix('\'')
            .and_then(|rest| rest.strip_suffix('\''))
            .or_else(|| {
                item.strip_prefix('"')
                    .and_then(|rest| rest.strip_suffix('"'))
            })
            .unwrap_or(item);
        patterns.push(item.to_owned());
    }
    (seen && !patterns.is_empty()).then_some(patterns)
}

/// The project directories `patterns` name below `base`, and `base` itself.
/// A pattern is a relative directory path whose last part may be `*`.
fn expand(base: &Path, patterns: &[String], root: &Path) -> Option<Vec<Project>> {
    let mut directories = vec![base.to_path_buf()];
    for pattern in patterns {
        let pattern = pattern.trim_end_matches('/');
        if pattern.is_empty()
            || pattern.starts_with(['!', '/', '.'])
            || pattern.contains(['\\', '{', '}', '[', ']', '?', '!'])
            || pattern.contains("**")
            || pattern
                .split('/')
                .any(|part| part.is_empty() || part == "..")
        {
            return None;
        }
        let parts: Vec<&str> = pattern.split('/').collect();
        let (last, parents) = parts.split_last()?;
        if parents.iter().any(|part| part.contains('*')) {
            return None;
        }
        let mut parent = base.to_path_buf();
        parent.extend(parents);
        if *last == "*" {
            let Ok(entries) = std::fs::read_dir(&parent) else {
                continue;
            };
            let mut found: Vec<PathBuf> = entries
                .filter_map(Result::ok)
                .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
                .map(|entry| entry.path())
                .filter(|path| {
                    path.file_name()
                        .is_some_and(|name| name != "node_modules" && name != ".git")
                })
                .collect();
            found.sort();
            directories.extend(found);
        } else if last.contains('*') {
            return None;
        } else {
            directories.push(parent.join(last));
        }
    }
    let mut projects: Vec<Project> = Vec::new();
    for directory in directories {
        let Ok(directory) = std::fs::canonicalize(&directory) else {
            continue;
        };
        if !directory.is_dir() {
            continue;
        }
        if !directory.starts_with(root) {
            return None;
        }
        if projects.iter().any(|known| known.directory == directory) {
            continue;
        }
        let Some(manifest) = read_manifest(&directory)? else {
            continue;
        };
        let name = manifest
            .get("name")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        projects.push(Project {
            directory,
            name,
            manifest,
        });
    }
    Some(projects)
}

/// `pnpm --filter <project> <verb>` for the one project selected.
fn project_run(verb: &[&str], project: &Project, root: &Path) -> Option<Action> {
    let (name, tail): (&str, Vec<String>) = match verb {
        ["exec", name, tail @ ..] => (name, tail.iter().map(|word| (*word).to_owned()).collect()),
        ["run", script, tail @ ..] => {
            let words = script_words(project, script)?;
            let (tool, own) = words.split_first()?;
            let mut arguments: Vec<String> = own.to_vec();
            arguments.extend(tail.iter().map(|word| (*word).to_owned()));
            return tool_run(tool, arguments, project, root);
        }
        _ => return None,
    };
    tool_run(name, tail, project, root)
}

fn tool_run(name: &str, arguments: Vec<String>, project: &Project, root: &Path) -> Option<Action> {
    // pnpm puts the project's own `.bin` first and the workspace root's next.
    let workspace_root = root;
    let entry = local_bin_entry(name, &project.directory, root)
        .or_else(|| local_bin_entry(name, workspace_root, root))?;
    let cwd = &project.directory;
    let arguments = arguments
        .iter()
        .map(|argument| relative_argument(argument, cwd, root))
        .collect();
    Some(Action::Run(Run {
        cwd: python_resolved(cwd, cwd.to_path_buf()),
        program: Program::Node {
            runtime_arguments: Vec::new(),
            entry,
        },
        arguments,
        stderr: Stderr::Keep,
        output: None,
        redirect: None,
    }))
}

/// The words of the script `name` when it is one local tool and its
/// arguments with no shell syntax, and no `pre` or `post` script runs around
/// it.
fn script_words(project: &Project, name: &str) -> Option<Vec<String>> {
    let scripts = project.manifest.get("scripts")?.as_object()?;
    if name.is_empty()
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b':'))
        || scripts.contains_key(&format!("pre{name}"))
        || scripts.contains_key(&format!("post{name}"))
    {
        return None;
    }
    let text = scripts.get(name)?.as_str()?;
    let words: Vec<String> = text.split_whitespace().map(str::to_owned).collect();
    (!words.is_empty()
        && words.len() <= 16
        && words.iter().all(|word| plain(word) && !word.contains('='))
        && !words[0].contains(['/', ':']))
    .then_some(words)
}

#[cfg(test)]
#[path = "windows_workspace_package_tests.rs"]
mod tests;
