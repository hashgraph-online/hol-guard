//! The chains the Windows workspace sandbox runs.
//!
//! macOS and Linux hand the whole command text to a shell inside the sandbox.
//! An AppContainer has no shell to hand it to, so the Windows sandbox runs a
//! command list this module reads itself: `cd` steps that only move the
//! directory the next step runs in, local tool runs, each with the `2>&1`,
//! `2>/dev/null` and bounded output filter the sink can apply to its captured
//! output, or a single `> file` inside the root that takes the run's output,
//! and the `echo` and `ls` steps the sink answers itself. `{ ...; }`
//! and `( ... )` groups are read as the steps they hold; a subshell group
//! puts the directory back when it ends. Anything else in the text is not
//! read, and the command keeps its review.
//!
//! The hook that admits a chain and the planner that runs it call the same
//! [`split`], so the runtime never plans a list the classifier did not read.
use super::contained_wrapper_plan::ContainedOutput;
use super::sink_peel::{
    filter_chain, lex, lex_globbed, operator, python_resolved, sibling_root, stderr_redirect, word,
    Token,
};
use run_step::{bare, run};
use std::path::{Path, PathBuf};

#[path = "windows_workspace_find.rs"]
mod find;
#[path = "windows_workspace_globs.rs"]
mod globs;
#[path = "windows_workspace_remove.rs"]
mod remove;

#[path = "windows_workspace_control.rs"]
mod control;

#[path = "windows_workspace_files.rs"]
mod files;
#[path = "windows_workspace_inherited_pythonpath.rs"]
mod inherited_pythonpath;
#[path = "windows_workspace_order.rs"]
mod order;
#[path = "windows_workspace_status.rs"]
mod status;
pub use files::FileStep;
use inherited_pythonpath::without_inherited_pythonpath;
pub use order::one_copy_runs;

/// The most steps one chain may hold.
const MAX_STEPS: usize = 8;

/// Which steps a list may hold beside the ones every reading takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reading {
    /// [`split`].
    Sandbox,
    /// [`split_with_hosts`].
    Hosts,
    /// [`split_boxed`].
    Boxed,
}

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
    /// `runtime` is the Bun the command named by its home path
    /// (`~/.bun/bin/bun`, where Bun's installer puts it); `None` for a bare
    /// `bun`, which the planner finds on `PATH`.
    Bun {
        entry: PathBuf,
        runtime: Option<PathBuf>,
    },
    /// `node_modules/.bin/<tool> ...`.
    Shim { tool: String },
    /// `[NAME=value ...] [timeout N] python3 [-u] [-I] [-S] - <<'PY' ... PY`:
    /// one Python program fed on a heredoc, run as `python3 -c <source>`. The
    /// settings in front are presentation and locale names the sink hands to
    /// the run, the interpreter flags pass through unchanged, and `timeout N`
    /// bounds the run.
    Python {
        interpreter: String,
        runtime_arguments: Vec<String>,
        source: String,
        environment: Vec<(String, String)>,
        timeout_seconds: Option<u64>,
    },
    /// `python3 [-u] [-I] [-S] <script>.py`: one Python script of the workspace,
    /// started by the path `script` names from the run's directory. Only
    /// [`split_boxed`] reads arguments after it. The interpreter is the
    /// first Python on `PATH`: an all-users one, or a copy of a complete
    /// per-user one. It starts on the private copy of the root, so the script
    /// runs the same file the hook judged.
    PythonScript {
        interpreter: String,
        runtime_arguments: Vec<String>,
        script: String,
    },
    /// `python3 [-u] [-I] [-S] -m unittest ...`: the standard library test
    /// runner, started by the same Python on the private copy. The
    /// run's directory comes first on the import path, so a `unittest` of the
    /// workspace would shadow it; that is the same workspace code a script
    /// step starts, and it runs in the same sandbox. No other module is read.
    PythonModule {
        interpreter: String,
        runtime_arguments: Vec<String>,
        module: String,
    },
    /// A read-only search or listing pipeline, each stage a program and its
    /// words. No program starts: `hol-guard-runtime` runs the stages in
    /// process against the live workspace, so it must itself keep every read
    /// inside the root and away from Git metadata and credential files. Only
    /// [`reader_step::admits`] stages are read.
    Reader { stages: Vec<Vec<String>> },
    /// `<environment>/<bin|Scripts>/pytest ...`: a virtual environment's own
    /// pytest launcher inside the root, spelled by the relative path
    /// `launcher` names from the run's directory. The sink runs it in the
    /// read-only pytest profile, as it runs the same command on its own.
    /// `python_path` is the one `PYTHONPATH=<folder>` setting in front of the
    /// launcher, a folder of the workspace named relative to the run's
    /// directory and outside the virtual environment; the runner passes it as
    /// its own option and checks it names a folder of the private copy.
    Pytest {
        launcher: String,
        python_path: Option<String>,
    },
    /// `cargo [+toolchain] build|check|test ...` of a crate the root holds,
    /// whose lockfile names no registry or Git source. The sink runs the
    /// toolchain on the private copy with no network; `toolchain` is the
    /// `+name` the command carried.
    Cargo { toolchain: Option<String> },
    /// `go build|test|vet ...` of a module the root holds that requires no
    /// other module. The sink runs the Go toolchain found on `PATH` from a
    /// copy of its root, on the private copy, with no network or module proxy.
    Go,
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
    /// The one file inside the root that `> file` sends the run's standard
    /// output to (with its standard error too after a `2>&1`). The sink writes
    /// it in the workspace once the run has ended, so later steps read it
    /// there. Set together with `output` only for a report's labels.
    pub redirect: Option<PathBuf>,
    /// Whether `redirect` is a scratch log in the profile's temporary folder
    /// rather than a file inside the root: the sink writes it there after the
    /// run, and the planner and the sink each check it again.
    pub scratch_log: bool,
}

/// A Git step that runs outside the sandbox, on the user's own repository.
/// Guard proves `text` on its own before the hook admits the list and again
/// when the sink reaches the step, as it does for the Git steps that end a
/// check chain.
#[derive(Debug, Clone, PartialEq)]
pub struct Host {
    pub cwd: PathBuf,
    /// The program the step starts: `git` or one of the [`READERS`].
    pub program: String,
    /// The arguments after the program.
    pub words: Vec<String>,
    /// The step as a command of its own, with the directory it runs in.
    pub text: String,
    /// `2>/dev/null` or `2>&1` ending the step. Neither opens a file, so the
    /// text Guard judges leaves it out and the sink applies it to the run.
    pub stderr: Stderr,
    /// The output filter chain after a Git step (`| tail -4`), which the sink
    /// applies to the step's captured output, as it does for a run's.
    pub output: Option<ContainedOutput>,
}

// A chain holds a handful of steps, built once per command, and almost every
// step is a `Run`; boxing it would add an allocation to the common case to
// shrink the rare ones.
#[allow(clippy::large_enum_variant)]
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
    /// `npm run <script>` where npm finds no manifest to read the script
    /// from: the sink writes `text` to standard error and ends the step with
    /// `status`, as npm does, without starting anything.
    Fail {
        text: String,
        status: i32,
    },
    /// `NAME=$?`: the sink keeps the status the step before it ended with,
    /// and the status is zero after it, as the shell's assignment leaves it.
    SaveStatus,
    /// `exit $NAME` ending the list, `NAME` the one variable a
    /// [`Action::SaveStatus`] set: the sink ends with the status it kept.
    ExitSaved,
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
    /// A step that changes files without starting a program. Only
    /// [`split_boxed`] reads one.
    Files(FileStep),
    /// `echo` with a `$?` between each two of `parts`: the status of the step
    /// before it. Only [`split_boxed`] reads one.
    PrintStatus {
        parts: Vec<String>,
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
    split_in(command, workspace, home, Reading::Sandbox, true)
}

/// [`split`], also reading what only the workspace sandbox runs: the steps of
/// [`FileStep`], arguments after a script and the `$?` an `echo` prints. The
/// harness's sandbox switch is on for every caller; without it a command keeps
/// the reading [`split`] gives it.
pub fn split_boxed(command: &str, workspace: &Path, home: Option<&str>) -> Option<Chain> {
    split(command, workspace, home).or_else(|| {
        let marked = status::marked(command)?;
        split_in(&marked, workspace, home, Reading::Boxed, true)
            .filter(|chain| !status::printed(chain) && !files::starts_what_it_wrote(chain))
    })
}

/// [`split`], also reading the Git steps that run outside the sandbox. The
/// hook admits such a step only after judging its [`Host::text`] on its own.
///
/// A list of Git steps, with the `cd`s and the reader steps between them, has
/// nothing to run in the sandbox. It needs at least one Git step: a list of
/// readers alone keeps the rules it had. It is read too: the hook judges each step on its own, and
/// the sink judges each again right before it runs, after the steps before it
/// have finished.
pub fn split_with_hosts(command: &str, workspace: &Path, home: Option<&str>) -> Option<Chain> {
    split_in(command, workspace, home, Reading::Hosts, true).or_else(|| {
        split_in(command, workspace, home, Reading::Hosts, false).filter(|chain| {
            chain.steps.len() > 1
                && chain
                    .steps
                    .iter()
                    .any(|step| matches!(step.action, Action::Host(_)))
                && chain
                    .steps
                    .iter()
                    .any(|step| matches!(&step.action, Action::Host(host) if host.program == "git"))
                && chain
                    .steps
                    .iter()
                    .all(|step| matches!(step.action, Action::Host(_) | Action::Enter { .. }))
        })
    })
}

/// `command` without its Git steps, written as a command the hook can judge
/// as the sandboxed part of the list, or `None` for any other shape.
pub fn without_hosts(command: &str) -> Option<String> {
    if let Some((head, link, heredoc)) = heredoc_after_list(command) {
        let kept = sandboxed_part(head)?;
        return Some(if kept.is_empty() {
            heredoc.to_owned()
        } else {
            let joiner = if link == Link::Then { " ; " } else { " && " };
            format!("{kept}{joiner}{heredoc}")
        });
    }
    if let Some((heredoc, tail)) = heredoc_before_list(command) {
        let kept = sandboxed_part(&tail)?;
        return Some(if kept.is_empty() {
            heredoc.to_owned()
        } else {
            format!("{heredoc}\n{kept}")
        });
    }
    sandboxed_part(command).filter(|kept| !kept.is_empty())
}

/// `python3 - <<'TAG' ... TAG` followed by more lines: one Python program fed
/// on a heredoc, then a command list on the lines after its end. Answers the
/// heredoc command and the list, its lines joined by `;` as the shell runs
/// them. Every line of the list must stand on its own, so no quote or
/// continuation carries one line into the next.
fn heredoc_before_list(command: &str) -> Option<(&str, String)> {
    let first_line = command.split('\n').next()?;
    let tag = first_line[first_line.find("<<")? + 2..]
        .trim()
        .trim_matches(|c| c == '\'' || c == '"');
    if tag.is_empty() || !tag.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    let mut end = None;
    let mut offset = 0;
    for line in command.split('\n') {
        offset += line.len() + 1;
        if offset > first_line.len() + 1 && line == tag {
            end = Some(offset - 1);
            break;
        }
    }
    let end = end?;
    let heredoc = &command[..end];
    let rest = command.get(end + 1..)?;
    crate::python_heredoc_eval::python_heredoc_argv(heredoc)?;
    let lines: Vec<&str> = rest
        .split('\n')
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    // A line may already end in `;`; it is the separator then, not a second
    // one. An escaped `\;` is a word, so such a line keeps its review.
    let lines: Vec<&str> = lines
        .into_iter()
        .map(|line| line.strip_suffix(';').map_or(line, str::trim_end))
        .collect();
    if lines.is_empty()
        || lines.iter().any(|line| {
            line.ends_with('\\')
                || line.ends_with(';')
                || line.contains("<<")
                || !lex(line).is_ok_and(|(tokens, exact)| exact && !tokens.is_empty())
        })
    {
        return None;
    }
    Some((heredoc, lines.join(" ; ")))
}

/// The commands of `command` other than its Git steps, rendered as shell
/// text; empty when every command is a Git step.
fn sandboxed_part(command: &str) -> Option<String> {
    let (tokens, exact) = lex(command).ok()?;
    if !exact || tokens.is_empty() {
        return None;
    }
    let mut kept = String::new();
    for (joiner, tokens) in commands(&tokens)? {
        // A reader the reader grammar plans runs in the sandbox's copy, so it
        // is judged with the sandboxed part.
        let planned_reader = tokens
            .first()
            .is_some_and(|first| reader_step::starts_reader(word(first)))
            && reader_step::may_plan(tokens);
        if is_host(tokens) && !planned_reader {
            continue;
        }
        if !kept.is_empty() {
            kept.push_str(if joiner == Link::Then { " ; " } else { " && " });
        }
        kept.push_str(&render(tokens));
    }
    Some(kept)
}

/// `<list> ; python3 - <<'TAG' ... TAG` (or `&&`): a command list on the
/// first line, then one Python program fed on a heredoc that ends the
/// command. Answers the list, how the program is joined to it, and the
/// heredoc command. The heredoc's own words in front of `<<` are plain, so
/// the last `;` or `&&` before them is the one that joins it to the list; a
/// separator inside a quote leaves a list the lexer refuses.
fn heredoc_after_list(command: &str) -> Option<(&str, Link, &str)> {
    let first_line = command.split('\n').next()?;
    let before = &first_line[..first_line.find("<<")?];
    let (at, link, width) = match (before.rfind(';'), before.rfind("&&")) {
        (Some(semi), Some(and)) if and > semi => (and, Link::And, 2),
        (Some(semi), _) => (semi, Link::Then, 1),
        (None, Some(and)) => (and, Link::And, 2),
        (None, None) => return None,
    };
    let head = command[..at].trim_end();
    let heredoc = command[at + width..].trim_start();
    (!head.is_empty() && crate::python_heredoc_eval::python_heredoc_argv(heredoc).is_some())
        .then_some((head, link, heredoc))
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

/// Programs that print what they read and that the sink may start outside
/// the sandbox, like a Git step, once Guard allows the step on its own. Guard
/// judges every such step as the command it is, flags included, so a write
/// (`sed -i`, a `w` script) or a read past the workspace keeps its review.
const READERS: [&str; 9] = [
    "cat", "grep", "head", "ls", "printf", "rg", "sed", "tail", "wc",
];

fn is_reader(tokens: &[Token]) -> bool {
    tokens
        .first()
        .is_some_and(|token| READERS.iter().any(|name| bare(word(token), name)))
}

fn is_host(tokens: &[Token]) -> bool {
    is_git(tokens) || is_reader(tokens)
}

fn split_in(
    command: &str,
    workspace: &Path,
    home: Option<&str>,
    reading: Reading,
    need_run: bool,
) -> Option<Chain> {
    // A `for` over literal words is the body written out once per word. Such a
    // list may hold no tool run: the shell's loop is what the generic review
    // cannot prove, and each step it expands to is one the sink answers.
    if let Some(expanded) = control::for_loop(command) {
        return split_in(&expanded, workspace, home, reading, false);
    }
    // An `if` whose test names a file of the workspace is answered now, and
    // the list is the body when the test holds.
    if let Some(body) = control::branch(command, workspace) {
        return split_in(&body, workspace, home, reading, need_run);
    }
    // `<run> > /tmp/<log> && echo <ok> || echo <failed>`: the report is the
    // sink's own line after the run, so it hangs on the run whose scratch log
    // the sink writes. Any other report keeps the shape the list had.
    if let Some(chain) = scratch_report_chain(command, workspace, home, reading, need_run) {
        return Some(chain);
    }
    if let Some(head) = saved_status(command) {
        return saved_status_chain(&head, workspace, home, reading, need_run);
    }
    if let Some(own) = without_inherited_pythonpath(command) {
        return split_in(&own, workspace, home, reading, need_run);
    }
    let command = home_bun::marked(command, home)?;
    let command = command.as_str();
    if let Some(argv) = crate::python_heredoc_eval::python_heredoc_argv(command) {
        return python_heredoc(argv, workspace, home);
    }
    if let Some((head, link, heredoc)) = heredoc_after_list(command) {
        return list_then_python(head, link, heredoc, workspace, home, reading);
    }
    if let Some((heredoc, tail)) = heredoc_before_list(command) {
        return python_then_list(heredoc, &tail, workspace, home, reading);
    }
    // An unquoted pattern is read as written only where [`rooted`] proves it
    // matches nothing, so the shell hands it over unchanged.
    let (tokens, exact, only_globs) = lex_globbed(command).ok()?;
    if !only_globs || tokens.is_empty() || !braces_unquoted(command, &tokens) {
        return None;
    }
    let globbed = !exact;
    let items = items(&tokens)?;
    let commands: Vec<(Link, &[Token])> = items
        .iter()
        .filter_map(|item| match item {
            Item::Command(link, tokens) => Some((*link, *tokens)),
            _ => None,
        })
        .collect();
    if !home_bun::marks_only_start_commands(&tokens, &commands) {
        return None;
    }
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
        .find_map(|root| rooted(&items, &root, home, reading, need_run, globbed))
}

/// The word [`saved_status`] puts in place of `NAME=$?`. A command that
/// already holds it is not read.
const SAVE_STATUS: &str = "__hol_guard_save_status__";

/// `<run> > /tmp/<log> [2>&1] && echo <ok> || echo <failed>`, read as the run
/// with the report as its output labels. `None` for any other list, which is
/// then read as the steps it holds.
fn scratch_report_chain(
    command: &str,
    workspace: &Path,
    home: Option<&str>,
    reading: Reading,
    need_run: bool,
) -> Option<Chain> {
    let (head, report) = crate::pretool::sink_peel::report_arms(command)?;
    let mut chain = split_in(&head, workspace, home, reading, need_run)?;
    // Only `cd` steps may come before it: the arm the shell reaches depends on
    // every step the report follows, and a `cd` the planner resolved cannot
    // fail.
    let (last, before) = chain.steps.split_last_mut()?;
    if !before
        .iter()
        .all(|step| matches!(step.action, Action::Enter { .. }))
    {
        return None;
    }
    let Action::Run(run) = &mut last.action else {
        return None;
    };
    if !run.scratch_log || run.output.is_some() {
        return None;
    }
    run.output = Some(report);
    Some(chain)
}

/// `<list>; NAME=$?; <list>; exit $NAME` with the save and the exit taken out
/// of the text: the save becomes the lone word [`SAVE_STATUS`], and the
/// `; exit $NAME` ending the command is dropped, for [`saved_status_chain`] to
/// put back as the last step.
///
/// `NAME=$?` and `exit $NAME` are the only `$` in the command, so nothing
/// else expands, and each stands between `;` separators as a command of its
/// own. A `#` would start a comment the shell drops, and a heredoc body could
/// hold either text, so neither is read.
fn saved_status(command: &str) -> Option<String> {
    if command.contains(SAVE_STATUS)
        || command.contains(['#', '\n'])
        || command.contains("<<")
        || command.matches('$').count() != 2
    {
        return None;
    }
    let trimmed = command.trim_end();
    let dollar = trimmed.rfind('$')?;
    let name = &trimmed[dollar + 1..];
    let valid = name
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    let spaced = &trimmed[..dollar];
    let before_name = spaced.trim_end_matches([' ', '\t']);
    if !valid || before_name.len() == spaced.len() {
        return None;
    }
    let head = before_name
        .strip_suffix("exit")?
        .trim_end_matches([' ', '\t'])
        .strip_suffix(';')?;
    let save = format!("{name}=$?");
    let at = head.find(&save)?;
    let (left, right) = (&head[..at], &head[at + save.len()..]);
    let left = left.trim_end_matches([' ', '\t']);
    let right = right.trim_start_matches([' ', '\t']);
    if !left.ends_with(';') || left.ends_with(";;") || !right.starts_with(';') {
        return None;
    }
    Some(format!("{left} {SAVE_STATUS} {right}"))
}

/// The chain of a [`saved_status`] command: the list read as usual, holding
/// exactly one save joined by `;`, then the exit that ends with its status.
fn saved_status_chain(
    head: &str,
    workspace: &Path,
    home: Option<&str>,
    reading: Reading,
    need_run: bool,
) -> Option<Chain> {
    let mut chain = split_in(head, workspace, home, reading, need_run)?;
    let saves: Vec<&Step> = chain
        .steps
        .iter()
        .filter(|step| matches!(step.action, Action::SaveStatus))
        .collect();
    if saves.len() != 1 || saves[0].link != Link::Then || chain.steps.len() >= MAX_STEPS {
        return None;
    }
    chain.steps.push(Step {
        link: Link::Then,
        action: Action::ExitSaved,
    });
    Some(chain)
}

/// A command list followed by a Python heredoc, as one chain. The Python step
/// runs from the workspace root, so the list before it must be read from that
/// root and must not change directory; it need not run a program itself.
fn list_then_python(
    head: &str,
    link: Link,
    heredoc: &str,
    workspace: &Path,
    home: Option<&str>,
    reading: Reading,
) -> Option<Chain> {
    let python = python_heredoc(
        crate::python_heredoc_eval::python_heredoc_argv(heredoc)?,
        workspace,
        home,
    )?;
    let listed = split_in(head, workspace, home, reading, false)?;
    if listed.root != python.root
        || listed
            .steps
            .iter()
            .any(|step| matches!(step.action, Action::Enter { .. }))
    {
        return None;
    }
    let mut steps = listed.steps;
    steps.extend(python.steps.into_iter().map(|step| Step { link, ..step }));
    (steps.len() <= MAX_STEPS).then_some(Chain {
        root: python.root,
        steps,
    })
}

/// A Python heredoc followed by a command list, as one chain: the reverse of
/// [`list_then_python`], with the same rules for the list. The shell runs the
/// first line of the list after the program whatever its status.
fn python_then_list(
    heredoc: &str,
    tail: &str,
    workspace: &Path,
    home: Option<&str>,
    reading: Reading,
) -> Option<Chain> {
    let python = python_heredoc(
        crate::python_heredoc_eval::python_heredoc_argv(heredoc)?,
        workspace,
        home,
    )?;
    // The pattern check in [`rooted`] reads the workspace as it is before the
    // Python step runs, which may create a name a pattern in the list would
    // match, so a list after the program is read only when every word is exact.
    let (tokens, exact) = lex(tail).ok()?;
    if !exact {
        return None;
    }
    // A `find` removal is the files its walk reaches now, before the Python
    // step runs and perhaps writes a file the walk would have reached, so it
    // is not read after the program.
    if items(&tokens)?.iter().any(|item| {
        matches!(item, Item::Command(_, words)
            if words.first().is_some_and(|(word, _)| word == "find"))
    }) {
        return None;
    }
    let listed = split_in(tail, workspace, home, reading, false)?;
    if listed.root != python.root
        || listed
            .steps
            .iter()
            .any(|step| matches!(step.action, Action::Enter { .. }))
    {
        return None;
    }
    let mut steps = python.steps;
    let mut listed = listed.steps.into_iter();
    let first = listed.next()?;
    steps.push(Step {
        link: Link::Then,
        ..first
    });
    steps.extend(listed);
    (steps.len() <= MAX_STEPS).then_some(Chain {
        root: python.root,
        steps,
    })
}

/// Settings a heredoc run may carry in front of the interpreter: the
/// presentation and locale names of the sink's closed list. The system names on
/// that list (`SystemRoot`, `PATHEXT`, ...) change how Windows finds programs
/// and libraries, so they are not taken from the command.
const PYTHON_SETTINGS: [&str; 13] = [
    "LANG",
    "LANGUAGE",
    "LC_ALL",
    "TZ",
    "CI",
    "NO_COLOR",
    "FORCE_COLOR",
    "TERM",
    "COLUMNS",
    "LINES",
    "PYTHONUTF8",
    "PYTHONIOENCODING",
    "PYTHONUNBUFFERED",
];

/// A single Python program fed on a heredoc, as a one-step chain run from the
/// workspace. `argv` is `[settings..., interpreter, flags..., "-c", source]`.
fn python_heredoc(argv: Vec<String>, workspace: &Path, home: Option<&str>) -> Option<Chain> {
    let at = argv.iter().position(|word| !word.contains('='))?;
    let environment = argv[..at]
        .iter()
        .map(|word| {
            let (name, value) = word.split_once('=')?;
            (PYTHON_SETTINGS.contains(&name) || (name == "PYTHONPATH" && workspace_relative(value)))
                .then(|| (name.to_owned(), value.to_owned()))
        })
        .collect::<Option<Vec<_>>>()?;
    let mut command = &argv[at..];
    // `timeout N` with a plain number of seconds, after the settings.
    let mut timeout_seconds = None;
    if command.first().map(String::as_str) == Some("timeout") {
        let seconds = command.get(1)?;
        if !seconds.bytes().all(|byte| byte.is_ascii_digit()) || seconds.starts_with('0') {
            return None;
        }
        timeout_seconds = Some(seconds.parse::<u64>().ok().filter(|n| *n <= 86_400)?);
        command = &command[2..];
    }
    let command = command.to_vec();
    // `python_runtime_args` takes only `-I`, `-S` and `-u` ahead of
    // `-c <source>`. `-u` stays a flag: `-I` makes Python ignore
    // `PYTHONUNBUFFERED`, so the setting would not carry it.
    let runtime_arguments = crate::contained_argv::python_runtime_args(&command)?;
    let [.., flag, source] = command.as_slice() else {
        return None;
    };
    if flag != "-c" || command.len() != runtime_arguments.len() + 3 {
        return None;
    }
    let root = std::fs::canonicalize(workspace).ok()?;
    if !admissible(&root, home) {
        return None;
    }
    let root = python_resolved(&root, root.clone());
    Some(Chain {
        steps: vec![Step {
            link: Link::First,
            action: Action::Run(Run {
                cwd: root.clone(),
                program: Program::Python {
                    interpreter: command[0].clone(),
                    runtime_arguments,
                    source: source.clone(),
                    environment,
                    timeout_seconds,
                },
                arguments: Vec::new(),
                stderr: Stderr::Keep,
                output: None,
                redirect: None,
                scratch_log: false,
            }),
        }],
        root,
    })
}

/// Whether a `PYTHONPATH` value is one directory inside the workspace, named
/// relative to it: the runner resolves it against the run's directory in the
/// private copy, so it can only ever name a folder of that copy.
fn workspace_relative(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with('/')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-/".contains(&byte))
        && value.split('/').all(|part| part != "..")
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

/// The canonical directory the Windows planner would root a sandbox in for a
/// session working in `workspace`, if it may root one. A program the sandbox
/// runs there may name this directory by its absolute path.
pub(super) fn admitted_root(workspace: &Path, home: Option<&str>) -> Option<PathBuf> {
    let root = std::fs::canonicalize(workspace).ok()?;
    admissible(&root, home).then_some(root)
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

/// Whether a planned step leaves the root's files as they are: a print, a
/// listing, a saved status or a change of directory.
fn leaves_root_unchanged(action: &Action) -> bool {
    matches!(
        action,
        Action::Print { .. }
            | Action::PrintStatus { .. }
            | Action::List { .. }
            | Action::SaveStatus
            | Action::Enter { .. }
    )
}

fn rooted(
    items: &[Item<'_>],
    root: &Path,
    home: Option<&str>,
    reading: Reading,
    need_run: bool,
    globbed: bool,
) -> Option<Chain> {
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
        let wide = reading == Reading::Boxed;
        if wide && first != "echo" && status::named(tokens) {
            return None;
        }
        let action = if first == SAVE_STATUS {
            // Only the pre-pass of [`saved_status`] writes this word, and only
            // as a command on its own.
            if tokens.len() != 1 || !groups.is_empty() {
                return None;
            }
            Action::SaveStatus
        } else if first == "cd" {
            let (directory, announce) = enter(tokens, &current, previous.as_deref(), root)?;
            previous = Some(std::mem::replace(&mut current, directory.clone()));
            Action::Enter {
                directory: python_resolved(&directory, directory.clone()),
                announce,
            }
        } else if is_git(tokens) {
            if reading != Reading::Hosts {
                return None;
            }
            Action::Host(host(tokens, &current, home)?)
        } else if let Some(step) = wide.then(|| files::step(tokens, &current, root)).flatten() {
            runs += 1;
            Action::Files(step)
        } else if first == "echo" {
            let text = print(tokens)?;
            match wide.then(|| status::parts(&text)).flatten() {
                Some(parts) => Action::PrintStatus { parts },
                None => Action::Print { text },
            }
        } else if let Some(directory) = (first == "ls")
            .then(|| list(tokens, &current, root))
            .flatten()
        {
            Action::List {
                directory: python_resolved(&directory, directory.clone()),
            }
        } else if first == "rm" {
            runs += 1;
            let (paths, recursive, force) = remove::remove(tokens, &current, root)?;
            Action::Remove {
                paths,
                recursive,
                force,
            }
        } else if let Some(action) = (first == "find")
            .then(|| {
                // The walk is read now, so an earlier step that can change the
                // root could change what it reaches.
                steps
                    .iter()
                    .all(|step: &Step| leaves_root_unchanged(&step.action))
                    .then(|| find::find_removal(tokens, &current, root))
                    .flatten()
            })
            .flatten()
        {
            runs += 1;
            action
        } else if let Some(run) = reader_step::starts_reader(first)
            .then(|| reader_step::reader(tokens, &current, root))
            .flatten()
        {
            runs += 1;
            Action::Run(run)
        } else if is_reader(tokens) {
            if reading != Reading::Hosts {
                return None;
            }
            Action::Host(reader(tokens, &current)?)
        } else if let Some(action) = package::filtered_run(tokens, &current, root).or_else(|| {
            // An earlier step that can change the root could write the
            // manifest npm reads, so the failure is planned only when every
            // step before it leaves the root as it is.
            steps
                .iter()
                .all(|step: &Step| leaves_root_unchanged(&step.action))
                .then(|| npm::npm_without_manifest(tokens, &current, root))
                .flatten()
        }) {
            runs += 1;
            action
        } else {
            runs += 1;
            Action::Run(run(tokens, &current, root, home, wide)?)
        };
        if globbed && !globs::patterns_match_nothing(tokens, &action, &steps, &current) {
            return None;
        }
        steps.push(Step { link, action });
        scope_ends.push(None);
    }
    let scope_ends: Vec<usize> = scope_ends
        .into_iter()
        .map(|end| end.unwrap_or(steps.len()))
        .collect();
    ((runs > 0 || !need_run) && directories_follow_the_plan(&steps, &scope_ends)).then(|| Chain {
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

/// The directory a host step's judged text names, as the user would write it: a
/// canonical drive path loses its `\\?\` prefix, which the hook would
/// otherwise judge as a device path rather than the workspace.
fn host_directory(current: &Path) -> PathBuf {
    let cwd = python_resolved(current, current.to_path_buf());
    let text = cwd.to_string_lossy().into_owned();
    match text.strip_prefix(r"\\?\") {
        Some(rest)
            if rest.as_bytes().get(1) == Some(&b':')
                && rest.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) =>
        {
            PathBuf::from(rest)
        }
        _ => cwd,
    }
}

/// A reader step: the program and its words, with no pipe, expansion or
/// redirect other than a trailing `2>/dev/null` or `2>&1`. A word with other
/// than plain characters is single-quoted in the text Guard judges, which a
/// POSIX shell reads back as the same word the sink hands the program.
fn reader(tokens: &[Token], current: &Path) -> Option<Host> {
    let (tokens, stderr) = host_stderr(tokens);
    if tokens.len() < 2
        || tokens
            .iter()
            .any(|token| operator(token).is_some() || token.0.is_empty() || token.0.contains('\n'))
    {
        return None;
    }
    let program = word(tokens.first()?).to_owned();
    // The host starts the reader with its words as written; an MSYS reader
    // takes a leading `@` as a file of more words, so each word must be one
    // the Windows command line carries to it unchanged.
    if !READERS.contains(&program.as_str())
        || !tokens
            .iter()
            .skip(1)
            .all(|token| reader_step::carried(&token.0))
    {
        return None;
    }
    let words: Vec<String> = tokens.iter().skip(1).map(|token| token.0.clone()).collect();
    let cwd = python_resolved(current, current.to_path_buf());
    let directory = host_directory(current).to_string_lossy().replace('\\', "/");
    if directory.contains('\'') {
        return None;
    }
    let text = format!("cd '{directory}' && {}", render(tokens));
    Some(Host {
        cwd,
        program,
        words,
        text,
        stderr,
        output: None,
    })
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

#[path = "windows_workspace_admitted.rs"]
mod admitted_list;
pub use admitted_list::{admitted, Admitted};
#[path = "windows_workspace_cargo.rs"]
pub mod cargo_step;
#[path = "windows_workspace_go.rs"]
pub mod go_step;
#[path = "windows_workspace_home_bun.rs"]
mod home_bun;
#[path = "windows_workspace_host.rs"]
mod host_step;
use host_step::{host, host_stderr};
#[path = "windows_workspace_npm.rs"]
mod npm;
#[path = "windows_workspace_package.rs"]
mod package;
#[path = "windows_workspace_pytest_path.rs"]
mod pytest_path;
#[path = "windows_workspace_run.rs"]
mod run_step;
#[path = "windows_workspace_scratch.rs"]
mod scratch;
pub use scratch::is_scratch_target;

#[path = "windows_workspace_reader.rs"]
pub mod reader_step;

#[cfg(test)]
#[path = "windows_workspace_control_tests.rs"]
mod control_tests;
#[cfg(test)]
#[path = "windows_workspace_runner_tests.rs"]
mod runner_tests;
#[cfg(test)]
#[path = "windows_workspace_tests.rs"]
mod tests;
