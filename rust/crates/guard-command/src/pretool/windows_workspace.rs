//! The chains the Windows workspace sandbox runs.
//!
//! macOS and Linux hand the whole command text to a shell inside the sandbox.
//! An AppContainer has no shell to hand it to, so the Windows sandbox runs a
//! command list this module reads itself: `cd` steps that only move the
//! directory the next step runs in, and local tool runs, each with the
//! `2>&1`, `2>/dev/null` and bounded output filter the sink can apply to its
//! captured output. Anything else in the text is not read, and the command
//! keeps its review.
//!
//! The hook that admits a chain and the planner that runs it call the same
//! [`split`], so the runtime never plans a list the classifier did not read.
use super::contained_wrapper_plan::ContainedOutput;
use super::sink_peel::{
    filter_chain, lex, operator, passthrough, python_resolved, sibling_root, stderr_redirect, word,
    Token, CORE_ARGUMENT_REJECT,
};
use std::path::{Component, Path, PathBuf};

/// The most steps one chain may hold.
const MAX_STEPS: usize = 8;
/// The bounds a `--max-old-space-size` option may name, in MiB.
const HEAP_MEGABYTES: std::ops::RangeInclusive<u32> = 16..=131_072;
/// Tools whose `node_modules/.bin` shim names a package the planner can run.
const SHIMMED_TOOLS: &[&str] = &["vite", "eslint", "tsc", "prettier"];

/// How a step is joined to the one before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Link {
    /// The first step.
    First,
    /// `&&`: runs only when the step before it succeeded.
    And,
    /// `;`: runs whatever the step before it did.
    Then,
}

/// The program a run starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Program {
    /// `node [--max-old-space-size=N] <entry> ...`.
    Node {
        runtime_arguments: Vec<String>,
        entry: PathBuf,
    },
    /// `bun <entry> ...`, where the entry is a file inside `node_modules`.
    Bun { entry: PathBuf },
    /// `node_modules/.bin/<tool> ...`.
    Shim { tool: String },
}

/// What a run does with its standard error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stderr {
    Keep,
    /// `2>&1` without a filter after it.
    Merge,
    /// `2>/dev/null`.
    Discard,
}

/// One local tool run.
#[derive(Debug, Clone, PartialEq)]
pub struct Run {
    pub cwd: PathBuf,
    pub program: Program,
    /// The arguments after the entry, with paths inside the root made relative
    /// to `cwd`: the run sees a private copy of the root, not the root itself.
    pub arguments: Vec<String>,
    pub stderr: Stderr,
    /// The output filter chain after the run, if any.
    pub output: Option<ContainedOutput>,
}

/// A Git step that runs outside the sandbox, on the user's own repository.
/// Guard proves `text` on its own before the hook admits the list and again
/// when the sink reaches the step, as it does for the Git steps that end a
/// check chain.
#[derive(Debug, Clone, PartialEq)]
pub struct Host {
    pub cwd: PathBuf,
    /// The arguments after `git`.
    pub words: Vec<String>,
    /// The step as a command of its own, with the directory it runs in.
    pub text: String,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    /// `cd <directory>`: only moves the directory the later steps run in.
    /// `announce` is set for `cd -`, which prints where it went.
    Enter {
        directory: PathBuf,
        announce: bool,
    },
    Run(Run),
    /// A Git step run outside the sandbox. Only [`split_with_hosts`] reads one.
    Host(Host),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Step {
    pub link: Link,
    pub action: Action,
}

/// A command list and the root of the private copy it runs in.
#[derive(Debug, Clone, PartialEq)]
pub struct Chain {
    pub root: PathBuf,
    pub steps: Vec<Step>,
}

/// `command` as a chain, or `None` for any other shape.
///
/// `workspace` is the session's workspace, which is also the directory the
/// command was issued from. A chain that works in a sibling repository (it
/// `cd`s there, or runs an entry that lives there) is rooted at that
/// repository instead. A chain always starts at its root, as the sink does, and
/// every directory and entry it names must lie inside it.
pub fn split(command: &str, workspace: &Path, home: Option<&str>) -> Option<Chain> {
    split_in(command, workspace, home, false)
}

/// [`split`], also reading the Git steps that run outside the sandbox. The
/// hook admits such a step only after judging its [`Host::text`] on its own.
pub fn split_with_hosts(command: &str, workspace: &Path, home: Option<&str>) -> Option<Chain> {
    split_in(command, workspace, home, true)
}

/// `command` without its Git steps, written as a command the hook can judge
/// as the sandboxed part of the list, or `None` for any other shape.
pub fn without_hosts(command: &str) -> Option<String> {
    let (tokens, exact) = lex(command).ok()?;
    if !exact || tokens.is_empty() {
        return None;
    }
    let mut kept = String::new();
    for (joiner, tokens) in commands(&tokens)? {
        if is_git(tokens) {
            continue;
        }
        if !kept.is_empty() {
            kept.push_str(if joiner == Link::Then { " ; " } else { " && " });
        }
        kept.push_str(&render(tokens));
    }
    (!kept.is_empty()).then_some(kept)
}

/// The tokens as shell text. A word the lexer read exactly and that holds
/// anything but plain characters is quoted whole.
fn render(tokens: &[Token]) -> String {
    tokens
        .iter()
        .map(|token| {
            if operator(token).is_some() || plain(&token.0) {
                token.0.clone()
            } else {
                format!("'{}'", token.0.replace('\'', "'\\''"))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// A word a POSIX shell reads back byte for byte. A backslash is not one: the
/// Windows lexer keeps it, but a POSIX shell drops it unquoted, so a word
/// holding one is quoted by `render` and keeps `host` from running the step.
fn plain(word: &str) -> bool {
    !word.is_empty()
        && word
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_./:=@%+,-".contains(c))
}

fn is_git(tokens: &[Token]) -> bool {
    tokens.first().is_some_and(|token| bare(word(token), "git"))
}

fn split_in(command: &str, workspace: &Path, home: Option<&str>, hosts: bool) -> Option<Chain> {
    let (tokens, exact) = lex(command).ok()?;
    if !exact || tokens.is_empty() {
        return None;
    }
    let commands = commands(&tokens)?;
    let workspace = std::fs::canonicalize(workspace).ok()?;
    let mut roots = vec![workspace.clone()];
    if let Some(root) = sibling_candidate(&commands, &workspace, home) {
        if !roots.contains(&root) {
            roots.push(root);
        }
    }
    roots
        .into_iter()
        .find_map(|root| rooted(&commands, &root, home, hosts))
}

/// The commands of a list, each with the operator that joined it.
fn commands(tokens: &[Token]) -> Option<Vec<(Link, &[Token])>> {
    let mut found = Vec::new();
    let mut link = Link::First;
    let mut start = 0;
    for (index, token) in tokens.iter().enumerate() {
        let joiner = match operator(token) {
            Some("&&") => Link::And,
            Some(";") => Link::Then,
            _ => continue,
        };
        if index == start {
            return None;
        }
        found.push((link, &tokens[start..index]));
        link = joiner;
        start = index + 1;
    }
    // A trailing `;` ends the list; a trailing `&&` waits for a command.
    if start < tokens.len() {
        found.push((link, &tokens[start..]));
    } else if link == Link::And {
        return None;
    }
    (!found.is_empty() && found.len() <= MAX_STEPS).then_some(found)
}

/// The sibling repository root the first `cd` or the first absolute entry
/// names, which roots the whole chain there.
fn sibling_candidate(
    commands: &[(Link, &[Token])],
    base: &Path,
    home: Option<&str>,
) -> Option<PathBuf> {
    commands.iter().find_map(|(_, tokens)| {
        let words: Vec<&str> = tokens.iter().map(word).collect();
        let target = if words.first() == Some(&"cd") {
            Path::new(words.get(1)?).to_path_buf()
        } else {
            words
                .iter()
                .skip(1)
                .map(Path::new)
                .find(|path| path.is_absolute())?
                .to_path_buf()
        };
        let target = std::fs::canonicalize(base.join(target)).ok()?;
        let directory = if target.is_dir() {
            target
        } else {
            target.parent()?.to_path_buf()
        };
        sibling_root(&directory, home)
    })
}

fn within(path: &Path, root: &Path) -> bool {
    path.starts_with(root)
}

/// Whether `root` may root a sandbox: a directory that is neither a drive or
/// filesystem root nor the home directory or one of its parents, whose
/// credentials a sandbox rooted there would hand to the run.
fn admissible(root: &Path, home: Option<&str>) -> bool {
    if !root.is_dir() || root.parent().is_none() {
        return false;
    }
    let Some(home) = home.and_then(|home| std::fs::canonicalize(home).ok()) else {
        return false;
    };
    !(root == home || home.starts_with(root))
}

fn rooted(
    commands: &[(Link, &[Token])],
    root: &Path,
    home: Option<&str>,
    hosts: bool,
) -> Option<Chain> {
    if !admissible(root, home) {
        return None;
    }
    let mut current = root.to_path_buf();
    let mut previous: Option<PathBuf> = None;
    let mut steps = Vec::new();
    let mut runs = 0usize;
    for (link, tokens) in commands {
        let action = if word(tokens.first()?) == "cd" {
            let (directory, announce) = enter(tokens, &current, previous.as_deref(), root)?;
            previous = Some(std::mem::replace(&mut current, directory.clone()));
            Action::Enter {
                directory: python_resolved(&directory, directory.clone()),
                announce,
            }
        } else if is_git(tokens) {
            if !hosts {
                return None;
            }
            Action::Host(host(tokens, &current)?)
        } else {
            runs += 1;
            Action::Run(run(tokens, &current, root)?)
        };
        steps.push(Step {
            link: *link,
            action,
        });
    }
    (runs > 0 && directories_follow_the_plan(&steps)).then(|| Chain {
        root: python_resolved(root, root.to_path_buf()),
        steps,
    })
}

/// Whether every step starts in the directory it was planned in.
///
/// The plan moves through every `cd`, as the shell does when each step
/// succeeds. A `cd` after `&&` is left out when an earlier run failed, which
/// would leave a later step in a directory the plan did not give it; only a
/// `cd` no step follows is harmless.
fn directories_follow_the_plan(steps: &[Step]) -> bool {
    let mut ran = false;
    for (index, step) in steps.iter().enumerate() {
        match step.action {
            Action::Enter { .. } => {
                let steps_follow = steps[index + 1..]
                    .iter()
                    .any(|later| !matches!(later.action, Action::Enter { .. }));
                if ran && step.link == Link::And && steps_follow {
                    return false;
                }
            }
            _ => ran = true,
        }
    }
    true
}

/// A Git step of plain words only: nothing the sandbox could not read back
/// from its text, and no pipe or redirect.
fn host(tokens: &[Token], current: &Path) -> Option<Host> {
    if tokens.len() < 2 || tokens.iter().any(|token| operator(token).is_some()) {
        return None;
    }
    let words: Vec<String> = tokens.iter().skip(1).map(|token| token.0.clone()).collect();
    if !words.iter().all(|word| plain(word)) {
        return None;
    }
    let cwd = python_resolved(current, current.to_path_buf());
    let directory = cwd.to_string_lossy().replace('\\', "/");
    if directory.contains('\'') {
        return None;
    }
    let text = format!("cd '{directory}' && git {}", words.join(" "));
    Some(Host { cwd, words, text })
}

/// The directory a `cd` step moves to, which must stay inside `root`, and
/// whether the shell prints it.
fn enter(
    tokens: &[Token],
    current: &Path,
    previous: Option<&Path>,
    root: &Path,
) -> Option<(PathBuf, bool)> {
    let [_, target] = tokens else {
        return None;
    };
    if target.1 {
        return None;
    }
    // `cd -` goes back to where the shell was before its last `cd`, which a
    // chain knows only once it has changed directory itself.
    let (directory, announce) = if target.0 == "-" {
        (previous?.to_path_buf(), true)
    } else {
        (std::fs::canonicalize(current.join(&target.0)).ok()?, false)
    };
    (directory.is_dir() && within(&directory, root)).then_some((directory, announce))
}

fn run(tokens: &[Token], current: &Path, root: &Path) -> Option<Run> {
    let (command, filters) = match tokens.iter().position(|token| operator(token) == Some("|")) {
        Some(index) => (&tokens[..index], Some(&tokens[index + 1..])),
        None => (tokens, None),
    };
    let (words, redirect) = stderr_redirect(command);
    let stages = match filters {
        Some(filters) => Some(filter_chain(filters).ok()?),
        None => None,
    };
    // `2>/dev/null` is the shell's own and is applied by the sink; a merge
    // before a filter is the filter's input, and a bare merge is one stream.
    let stderr = match redirect {
        Some("2>/dev/null") => Stderr::Discard,
        Some("2>&1") => Stderr::Merge,
        _ => Stderr::Keep,
    };
    let merged = stderr == Stderr::Merge;
    let output = stages.map(|stages| output(stages, merged));
    if words.iter().any(|token| token.1) || words.is_empty() {
        return None;
    }
    let words: Vec<&str> = words.iter().map(word).collect();
    if words
        .iter()
        .any(|word| word.chars().any(|c| CORE_ARGUMENT_REJECT.contains(c)))
    {
        return None;
    }
    let (program, rest) = program(&words, current, root)?;
    let arguments = rest
        .iter()
        .map(|argument| relative_argument(argument, current, root))
        .collect();
    Some(Run {
        cwd: python_resolved(current, current.to_path_buf()),
        program,
        arguments,
        // The merge belongs to the filter that reads it once there is one.
        stderr: if output.is_some() && merged {
            Stderr::Keep
        } else {
            stderr
        },
        output,
    })
}

/// The output the sink keeps of a run piped through `stages`.
fn output(stages: Vec<Vec<String>>, merge_stderr: bool) -> ContainedOutput {
    let bounded = match stages.as_slice() {
        [stage] if stage.len() == 2 && matches!(stage[0].as_str(), "head" | "tail") => Some((
            if stage[0] == "head" { "head" } else { "tail" },
            stage[1].parse().unwrap_or(0),
        )),
        _ => None,
    };
    match bounded {
        Some((kind, count)) => ContainedOutput {
            kind,
            count,
            merge_stderr,
            ..passthrough()
        },
        None => ContainedOutput {
            kind: "pipe",
            merge_stderr,
            stages,
            ..passthrough()
        },
    }
}

fn program<'a>(
    words: &'a [&'a str],
    current: &Path,
    root: &Path,
) -> Option<(Program, &'a [&'a str])> {
    let (first, rest) = words.split_first()?;
    if bare(first, "node") {
        let mut runtime_arguments = Vec::new();
        let mut rest = rest;
        if let Some((option, tail)) = rest.split_first() {
            if option.starts_with("--") {
                heap_option(option)?;
                runtime_arguments.push((*option).to_owned());
                rest = tail;
            }
        }
        let (entry, tail) = rest.split_first()?;
        return Some((
            Program::Node {
                runtime_arguments,
                entry: installed_file(entry, current, root)?,
            },
            tail,
        ));
    }
    if bare(first, "bun") {
        let (entry, tail) = rest.split_first()?;
        return Some((
            Program::Bun {
                entry: installed_file(entry, current, root)?,
            },
            tail,
        ));
    }
    // A package's own shim, spelled by path.
    let shim = installed_file(first, current, root)?;
    let tool = shim.file_stem()?.to_str()?.to_ascii_lowercase();
    (shim.parent()?.file_name()? == ".bin"
        && SHIMMED_TOOLS.contains(&tool.as_str())
        && shim.extension().is_none())
    .then_some((Program::Shim { tool }, rest))
}

/// `first` as the shell finds it on `PATH`: the bare name, with or without
/// `.exe`, never a path that would name another program.
fn bare(first: &str, name: &str) -> bool {
    let lower = first.to_ascii_lowercase();
    lower == name || lower == format!("{name}.exe")
}

fn heap_option(argument: &str) -> Option<u32> {
    let value = argument.strip_prefix("--max-old-space-size=")?;
    if value.is_empty() || value.len() > 6 || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value
        .parse::<u32>()
        .ok()
        .filter(|size| HEAP_MEGABYTES.contains(size))
}

/// A file a word names that lies inside a `node_modules` directory of `root`.
fn installed_file(word: &str, current: &Path, root: &Path) -> Option<PathBuf> {
    let file = std::fs::canonicalize(current.join(word)).ok()?;
    let inside = file.strip_prefix(root).ok()?;
    (file.is_file()
        && inside
            .components()
            .any(|part| matches!(part, Component::Normal(name) if name == "node_modules")))
    .then_some(file)
}

/// An argument naming a path inside `root` as the path from `current`, which
/// reads the same file in the private copy of the root. Any other argument is
/// returned as written.
fn relative_argument(argument: &str, current: &Path, root: &Path) -> String {
    let (prefix, path) = match argument.split_once('=') {
        Some((option, value)) if option.starts_with('-') => (format!("{option}="), value),
        _ => (String::new(), argument),
    };
    let spelled = Path::new(path);
    if !spelled.is_absolute() {
        return argument.to_owned();
    }
    // `root` is the resolved path, so the argument is resolved the same way;
    // a path that does not exist yet is resolved through its nearest existing
    // parent so both carry the same prefix.
    let named = resolved_with_missing_tail(spelled);
    let Ok(inside) = named.strip_prefix(root) else {
        return argument.to_owned();
    };
    let Ok(from) = current.strip_prefix(root) else {
        return argument.to_owned();
    };
    let mut relative: PathBuf = from.components().map(|_| Component::ParentDir).collect();
    relative.push(inside);
    let text = relative.to_string_lossy().replace('\\', "/");
    format!("{prefix}{}", if text.is_empty() { "." } else { &text })
}

/// `path` resolved, with a tail that does not exist yet appended to its
/// nearest resolved parent. A tail holding `.` or `..` is left as written,
/// because it cannot be shown to stay where it appears to.
fn resolved_with_missing_tail(path: &Path) -> PathBuf {
    if let Ok(found) = std::fs::canonicalize(path) {
        return found;
    }
    let mut tail = Vec::new();
    let mut parent = path;
    while let Some(next) = parent.parent() {
        let Some(name) = parent.file_name() else {
            return path.to_path_buf();
        };
        tail.push(name);
        if let Ok(found) = std::fs::canonicalize(next) {
            let mut resolved = found;
            resolved.extend(tail.iter().rev());
            return resolved;
        }
        parent = next;
    }
    path.to_path_buf()
}

#[cfg(test)]
#[path = "windows_workspace_tests.rs"]
mod tests;
