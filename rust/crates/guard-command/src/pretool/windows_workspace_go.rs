//! The `go build|test|vet` step of a Windows workspace command list.
//!
//! The sink runs the Go toolchain found on `PATH` from a copy of its root
//! placed beside the private copy of the workspace, with no network, no
//! module proxy, no toolchain download, the user's `go env` file ignored, and
//! a private build cache, module cache and `GOPATH`. What the sandbox cannot
//! answer for stays with the review: a module that requires or replaces
//! another module, which would have to come from outside the root, and every
//! option that starts another program, writes outside the build cache, or
//! changes which files go reads.
use super::Program;
use std::path::{Component, Path};

const VERBS: &[&str] = &["build", "test", "vet"];
/// Options that take no value and only say what the run reports or how
/// strictly it builds.
const FLAGS: &[&str] = &[
    "-v",
    "-short",
    "-failfast",
    "-benchmem",
    "-json",
    "-cover",
    "-trimpath",
    "-a",
    "-x",
    "-n",
];
/// Options whose value is a pattern the test binary matches names against.
const PATTERNS: &[&str] = &["-run", "-bench", "-skip", "-list"];
/// Options whose value is a count, a duration or a short word list. `-p` is
/// not one: the sandbox fixes how many builds run at once so the compiler
/// workers fit its process limit.
const SETTINGS: &[&str] = &[
    "-count",
    "-benchtime",
    "-timeout",
    "-cpu",
    "-parallel",
    "-shuffle",
    "-tags",
    "-covermode",
];
const MAX_MODULE_BYTES: u64 = 64 * 1024;
const MAX_VALUE_BYTES: usize = 200;

/// The go program and its arguments for `go <words>`, when the words are a
/// local build, test or vet of a module the workspace holds.
pub(super) fn program<'a>(
    words: &'a [&'a str],
    current: &Path,
    root: &Path,
) -> Option<(Program, &'a [&'a str])> {
    arguments_admitted(words)?;
    workspace_admitted(current, root)?;
    Some((Program::Go, words))
}

/// Whether the words are `<verb> [options] [packages]` made only of options
/// this step reads and packages named relative to the run's directory.
pub fn arguments_admitted(arguments: &[&str]) -> Option<()> {
    let (verb, rest) = arguments.split_first()?;
    if !VERBS.contains(verb) {
        return None;
    }
    let test = *verb == "test";
    let mut words = rest.iter().copied();
    while let Some(word) = words.next() {
        if !word.starts_with('-') {
            package(word)?;
            continue;
        }
        if FLAGS.contains(&word) {
            continue;
        }
        let (option, attached) = match word.split_once('=') {
            Some((option, value)) => (option, Some(value)),
            None => (word, None),
        };
        let pattern = PATTERNS.contains(&option);
        if !(pattern || SETTINGS.contains(&option)) {
            return None;
        }
        // Only `go test` hands these to the test binary or reads them.
        if !test && option != "-tags" {
            return None;
        }
        let value = match attached {
            Some(value) => value,
            None => words.next()?,
        };
        if pattern {
            matcher(value)?;
        } else {
            setting(value)?;
        }
    }
    Some(())
}

/// A name pattern: printable text with no quote, never an option, and never
/// shaped like an absolute path. The run rewrites absolute workspace paths to
/// relative ones, so such a pattern would reach Go changed and could select
/// other tests or none.
fn matcher(value: &str) -> Option<()> {
    (!value.is_empty()
        && value.len() <= MAX_VALUE_BYTES
        && !value.starts_with(['-', '/', '\\'])
        && !value.contains(':')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'"'))
    .then_some(())
}

/// A count, duration or comma list of plain words.
fn setting(value: &str) -> Option<()> {
    (!value.is_empty()
        && value.len() <= 64
        && !value.starts_with('-')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".,_".contains(&byte)))
    .then_some(())
}

/// A package named from the run's directory: `.`, `./...`, or `./` followed
/// by plain folder names, optionally ending in `/...`. Never an import path,
/// a drive, a root or a parent step.
fn package(value: &str) -> Option<()> {
    if value == "." || value == "./..." {
        return Some(());
    }
    let inner = value.strip_prefix("./")?;
    let inner = inner.strip_suffix("/...").unwrap_or(inner);
    (!inner.is_empty()
        && value.len() <= MAX_VALUE_BYTES
        && inner.split('/').all(|part| {
            !part.is_empty()
                && !part.starts_with('.')
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
        })
        && Path::new(inner)
            .components()
            .all(|part| matches!(part, Component::Normal(_))))
    .then_some(())
}

/// Whether the module the run stands in needs nothing from outside the root:
/// the nearest `go.mod` from `current` up to `root` lies inside the root and
/// requires, replaces and names as tools no other module, and no `go.work`
/// from `current` up to the drive root joins it to other modules. The sandbox
/// runs with workspaces off, so a run that a `go.work` resolves would fail.
pub fn workspace_admitted(current: &Path, root: &Path) -> Option<()> {
    let root = root.canonicalize().ok()?;
    let current = current.canonicalize().ok()?;
    if current
        .ancestors()
        .any(|folder| std::fs::symlink_metadata(folder.join("go.work")).is_ok())
    {
        return None;
    }
    let mut probe = current;
    let module = loop {
        if !probe.starts_with(&root) {
            return None;
        }
        if probe.join("go.mod").exists() {
            break probe.join("go.mod");
        }
        if probe == root {
            return None;
        }
        probe = probe.parent()?.to_path_buf();
    };
    module_is_local(&module)
}

fn module_is_local(module: &Path) -> Option<()> {
    let metadata = std::fs::symlink_metadata(module).ok()?;
    if !metadata.is_file() || metadata.len() > MAX_MODULE_BYTES {
        return None;
    }
    let text = std::fs::read_to_string(module).ok()?;
    text.lines()
        .map(|line| line.trim_start())
        .all(|line| {
            let directive = line
                .split(|c: char| c.is_whitespace() || c == '(')
                .next()
                .unwrap_or("");
            !matches!(directive, "require" | "replace" | "tool" | "retract")
        })
        .then_some(())
}

#[cfg(test)]
#[path = "windows_workspace_go_tests.rs"]
mod tests;
