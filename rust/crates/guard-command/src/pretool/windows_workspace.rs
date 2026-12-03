//! The chains the Windows workspace sandbox runs.
//!
//! macOS and Linux hand the whole command text to a shell inside the sandbox.
//! An AppContainer has no shell to hand it to, so the Windows sandbox runs a
//! command list this module reads itself: `cd` steps that only move the
//! directory the next step runs in, local tool runs, each with the `2>&1`,
//! `2>/dev/null` and bounded output filter the sink can apply to its captured
//! output, and the `echo` and `ls` steps the sink answers itself. `{ ...; }`
//! and `( ... )` groups are read as the steps they hold; a subshell group
//! puts the directory back when it ends. Anything else in the text is not
//! read, and the command keeps its review.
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
    /// `echo <words>`: the sink prints `text` itself.
    Print {
        text: String,
    },
    /// `ls [directory]`: the sink lists `directory`, a directory inside the
    /// root, itself. Every run before it has already copied its changes back.
    List {
        directory: PathBuf,
    },
    /// `rm [-r] [-f] <path> ...`: the sink removes `paths`, each an entry
    /// inside the root that is neither the root, a link, nor in or of Git's
    /// own directory. `recursive` lets it remove a directory; `force` keeps a
    /// missing entry from failing the step.
    Remove {
        paths: Vec<PathBuf>,
        recursive: bool,
        force: bool,
    },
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
    if !exact || tokens.is_empty() || !braces_unquoted(command, &tokens) {
        return None;
    }
    let items = items(&tokens)?;
    let commands: Vec<(Link, &[Token])> = items
        .iter()
        .filter_map(|item| match item {
            Item::Command(link, tokens) => Some((*link, *tokens)),
            _ => None,
        })
        .collect();
    let workspace = std::fs::canonicalize(workspace).ok()?;
    let mut roots = vec![workspace.clone()];
    // A subshell puts back the directory it started in. Rooted at a sibling,
    // the planner would start there rather than in the workspace the shell
    // starts in, so a step after the subshell would run in the wrong
    // directory. Such a chain is read from the workspace only.
    let subshell = items
        .iter()
        .any(|item| matches!(item, Item::Open { subshell: true }));
    if let Some(root) = (!subshell)
        .then(|| sibling_candidate(&commands, &workspace, home))
        .flatten()
    {
        if !roots.contains(&root) {
            roots.push(root);
        }
    }
    roots
        .into_iter()
        .find_map(|root| rooted(&items, &root, home, hosts))
}

/// Whether every `{` and `}` word the lexer read is a bare word in the
/// command text. The lexer drops quotes, so `"{"` reads as the group keyword
/// a shell would run as a command name; such a command is not read.
fn braces_unquoted(command: &str, tokens: &[Token]) -> bool {
    let lexed = tokens
        .iter()
        .filter(|token| matches!(word(token), "{" | "}"))
        .count();
    let mut bare = 0usize;
    let mut current = String::new();
    let mut marked = false;
    let mut quote: Option<char> = None;
    let mut characters = command.chars();
    let mut finish = |current: &mut String, marked: &mut bool| {
        if !*marked && matches!(current.as_str(), "{" | "}") {
            bare += 1;
        }
        current.clear();
        *marked = false;
    };
    while let Some(character) = characters.next() {
        match quote {
            Some(open) if character == open => quote = None,
            Some('"') if character == '\\' => {
                current.push(character);
                if let Some(next) = characters.next() {
                    current.push(next);
                }
            }
            Some(_) => current.push(character),
            None if character == '\\' => {
                marked = true;
                current.push(character);
                if let Some(next) = characters.next() {
                    current.push(next);
                }
            }
            None if character == '\'' || character == '"' => {
                marked = true;
                quote = Some(character);
            }
            None if character == ' ' || character == '\t' || "();<>|&\n".contains(character) => {
                finish(&mut current, &mut marked);
            }
            None => current.push(character),
        }
    }
    finish(&mut current, &mut marked);
    bare == lexed
}

/// One element of a command list: a command with the operator that joined
/// it, or the edge of a group. The first command inside a group carries the
/// operator that joined the group.
#[derive(Debug, Clone, Copy)]
enum Item<'a> {
    Command(Link, &'a [Token]),
    /// `(` when `subshell`, else `{`.
    Open {
        subshell: bool,
    },
    Close,
}

/// The deepest group nesting a list may hold.
const MAX_GROUP_DEPTH: usize = 4;

/// The commands of a list, each with the operator that joined it, and the
/// groups around them.
///
/// A group is read as the commands it holds. That keeps the shell's meaning
/// except for a group joined by `&&` that holds a `;`: `a && { b; c; }`
/// leaves `c` out when `a` fails, while the flat list would run it. Such a
/// group is not read.
fn items(tokens: &[Token]) -> Option<Vec<Item<'_>>> {
    let mut found = Vec::new();
    let mut link = Link::First;
    // Each open group: whether it is a subshell, the operator that joined
    // it, and whether a `;` inside it joins two commands.
    let mut groups: Vec<(bool, Link, bool)> = Vec::new();
    let mut commands = 0usize;
    let mut index = 0;
    // `true` while the next token must start a command.
    let mut expect = true;
    while index < tokens.len() {
        let token = &tokens[index];
        if expect {
            let open = match (operator(token), word(token)) {
                (Some("("), _) => Some(true),
                (None, "{") => Some(false),
                _ => None,
            };
            if let Some(subshell) = open {
                if groups.len() >= MAX_GROUP_DEPTH {
                    return None;
                }
                groups.push((subshell, link, false));
                found.push(Item::Open { subshell });
                index += 1;
                continue;
            }
            // `{ a; }` and `( a; )`: a `;` ends the last command.
            let close = match (operator(token), word(token)) {
                (Some(")"), _) => Some(true),
                (None, "}") => Some(false),
                _ => None,
            };
            if let Some(subshell) = close {
                if link != Link::Then || !close_group(&mut groups, &mut found, subshell)? {
                    return None;
                }
                index += 1;
                expect = false;
                continue;
            }
            if operator(token).is_some() {
                return None;
            }
            let start = index;
            while index < tokens.len()
                && !matches!(operator(&tokens[index]), Some("&&" | ";" | "(" | ")"))
            {
                index += 1;
            }
            commands += 1;
            found.push(Item::Command(link, &tokens[start..index]));
            expect = false;
            continue;
        }
        match operator(token) {
            Some("&&") => {
                link = Link::And;
                expect = true;
            }
            Some(";") => {
                link = Link::Then;
                expect = true;
                // A `;` right before a group's end only ends its last command.
                let ends_group = tokens.get(index + 1).is_some_and(|next| {
                    operator(next) == Some(")") || (operator(next).is_none() && word(next) == "}")
                });
                if !ends_group {
                    if let Some(group) = groups.last_mut() {
                        group.2 = true;
                    }
                }
            }
            Some(")") => {
                if !close_group(&mut groups, &mut found, true)? {
                    return None;
                }
            }
            _ => return None,
        }
        index += 1;
    }
    // A trailing `;` ends the list; a trailing `&&` waits for a command.
    if !groups.is_empty() || (expect && link == Link::And) || commands == 0 {
        return None;
    }
    (commands <= MAX_STEPS).then_some(found)
}

/// Close the innermost group, which must be a `subshell` one. A group joined
/// by `&&` may not hold a joining `;`, and its parent learns of one inside it.
fn close_group(
    groups: &mut Vec<(bool, Link, bool)>,
    found: &mut Vec<Item<'_>>,
    subshell: bool,
) -> Option<bool> {
    let (kind, link, joins) = groups.pop()?;
    if kind != subshell || matches!(found.last(), Some(Item::Open { .. })) {
        return Some(false);
    }
    if joins && link == Link::And {
        return Some(false);
    }
    if joins {
        if let Some(parent) = groups.last_mut() {
            parent.2 = true;
        }
    }
    found.push(Item::Close);
    Some(true)
}

/// The commands of a list without groups, each with the operator that
/// joined it.
fn commands(tokens: &[Token]) -> Option<Vec<(Link, &[Token])>> {
    items(tokens)?
        .into_iter()
        .map(|item| match item {
            Item::Command(link, tokens) => Some((link, tokens)),
            Item::Open { .. } | Item::Close => None,
        })
        .collect()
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

/// The directory a step runs in and the one `cd -` returns to.
type Directories = (PathBuf, Option<PathBuf>);

fn rooted(items: &[Item<'_>], root: &Path, home: Option<&str>, hosts: bool) -> Option<Chain> {
    if !admissible(root, home) {
        return None;
    }
    let mut current = root.to_path_buf();
    let mut previous: Option<PathBuf> = None;
    let mut steps = Vec::new();
    // Where each step's directory stops counting: the end of the subshell
    // it runs in, or the end of the list.
    let mut scope_ends: Vec<Option<usize>> = Vec::new();
    // Each open group: the directories to put back when a subshell ends and
    // the first step inside it.
    let mut groups: Vec<(Option<Directories>, usize)> = Vec::new();
    let mut runs = 0usize;
    for item in items {
        let (link, tokens) = match *item {
            Item::Open { subshell } => {
                let saved = subshell.then(|| (current.clone(), previous.clone()));
                groups.push((saved, steps.len()));
                continue;
            }
            Item::Close => {
                let (saved, first) = groups.pop()?;
                if let Some((directory, before)) = saved {
                    current = directory;
                    previous = before;
                    for end in &mut scope_ends[first..] {
                        end.get_or_insert(steps.len());
                    }
                }
                continue;
            }
            Item::Command(link, tokens) => (link, tokens),
        };
        let first = word(tokens.first()?);
        let action = if first == "cd" {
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
        } else if first == "echo" {
            Action::Print {
                text: print(tokens)?,
            }
        } else if first == "ls" {
            let directory = list(tokens, &current, root)?;
            Action::List {
                directory: python_resolved(&directory, directory.clone()),
            }
        } else if first == "rm" {
            runs += 1;
            let (paths, recursive, force) = remove(tokens, &current, root)?;
            Action::Remove {
                paths,
                recursive,
                force,
            }
        } else {
            runs += 1;
            Action::Run(run(tokens, &current, root)?)
        };
        steps.push(Step { link, action });
        scope_ends.push(None);
    }
    let scope_ends: Vec<usize> = scope_ends
        .into_iter()
        .map(|end| end.unwrap_or(steps.len()))
        .collect();
    (runs > 0 && directories_follow_the_plan(&steps, &scope_ends)).then(|| Chain {
        root: python_resolved(root, root.to_path_buf()),
        steps,
    })
}

/// Whether every step starts in the directory it was planned in.
///
/// The plan moves through every `cd`, as the shell does when each step
/// succeeds. A `cd` after `&&` is left out when an earlier step failed, and
/// so is every `&&` step after it; a step joined by `;` would then run in a
/// directory the plan did not give it. A `cd` is harmless when no such step
/// follows before its subshell ends and puts the directory back.
fn directories_follow_the_plan(steps: &[Step], scope_ends: &[usize]) -> bool {
    let mut ran = false;
    for (index, step) in steps.iter().enumerate() {
        match step.action {
            Action::Enter { .. } => {
                let runs_anyway = steps[index + 1..scope_ends[index]]
                    .iter()
                    .any(|later| later.link == Link::Then);
                if ran && step.link == Link::And && runs_anyway {
                    return false;
                }
            }
            _ => ran = true,
        }
    }
    true
}

/// Characters an `echo` word may hold: nothing a shell expands or globs.
fn printable(word: &str) -> bool {
    !word.is_empty()
        && word
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || " _./:=@%+,-#!".contains(c))
}

/// The line `echo <words>` prints. Options and words a shell would expand
/// are not read.
fn print(tokens: &[Token]) -> Option<String> {
    let words = &tokens[1..];
    if words.iter().any(|token| operator(token).is_some()) {
        return None;
    }
    if words.first().is_some_and(|token| token.0.starts_with('-')) {
        return None;
    }
    if !words.iter().all(|token| printable(&token.0)) {
        return None;
    }
    let text: Vec<&str> = words.iter().map(|token| token.0.as_str()).collect();
    Some(format!("{}\n", text.join(" ")))
}

/// The directory `ls [-1] [directory]` lists, which must lie inside `root`.
fn list(tokens: &[Token], current: &Path, root: &Path) -> Option<PathBuf> {
    let mut target: Option<&str> = None;
    for token in &tokens[1..] {
        if operator(token).is_some() {
            return None;
        }
        match token.0.as_str() {
            "-1" => {}
            word if word.starts_with('-') || target.is_some() || !plain(word) => return None,
            word => target = Some(word),
        }
    }
    let directory = match target {
        Some(target) => std::fs::canonicalize(current.join(target)).ok()?,
        None => current.to_path_buf(),
    };
    (directory.is_dir() && within(&directory, root)).then_some(directory)
}

/// The most entries one `rm` step may name.
const MAX_REMOVALS: usize = 16;

/// The entries `rm [-r|-R] [-f] <path> ...` removes, and its two switches.
///
/// Each operand is a plain relative word (quotes around one change
/// nothing) whose parent resolves inside `root`.
/// The root itself, Git's own directory and anything in it, a link (which
/// `rm` would remove in place of what it names, but whose spelling a later
/// step could still follow), and a directory without `-r` are not read.
fn remove(tokens: &[Token], current: &Path, root: &Path) -> Option<(Vec<PathBuf>, bool, bool)> {
    let (mut recursive, mut force) = (false, false);
    let mut paths = Vec::new();
    for token in &tokens[1..] {
        if operator(token).is_some() || token.1 {
            return None;
        }
        let text = token.0.as_str();
        if let Some(flags) = text.strip_prefix('-') {
            if !paths.is_empty() || flags.is_empty() {
                return None;
            }
            for flag in flags.chars() {
                match flag {
                    'r' | 'R' => recursive = true,
                    'f' => force = true,
                    _ => return None,
                }
            }
            continue;
        }
        if !plain(text) || paths.len() == MAX_REMOVALS {
            return None;
        }
        paths.push(removable(text, current, root, recursive)?);
    }
    (!paths.is_empty()).then_some((paths, recursive, force))
}

/// The entry one `rm` operand names, when it may be removed (see [`remove`]).
fn removable(operand: &str, current: &Path, root: &Path, recursive: bool) -> Option<PathBuf> {
    let spelled = Path::new(operand);
    // A drive prefix (`C:x`) names a directory other than the current one.
    if spelled.is_absolute() || operand.ends_with('/') || operand.contains(':') {
        return None;
    }
    let mut parts = spelled.components();
    let Some(Component::Normal(name)) = parts.next_back() else {
        return None;
    };
    let parent = std::fs::canonicalize(current.join(parts.as_path())).ok()?;
    let entry = parent.join(name);
    if !within(&parent, root) || entry == root {
        return None;
    }
    let inside = entry.strip_prefix(root).ok()?;
    if inside
        .components()
        .any(|part| part.as_os_str().eq_ignore_ascii_case(".git"))
    {
        return None;
    }
    if let Ok(found) = std::fs::symlink_metadata(&entry) {
        if found.file_type().is_symlink() || (found.is_dir() && !recursive) {
            return None;
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const REPARSE_POINT: u32 = 0x400;
            if found.file_attributes() & REPARSE_POINT != 0 {
                return None;
            }
        }
    }
    Some(python_resolved(&entry, entry.clone()))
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
