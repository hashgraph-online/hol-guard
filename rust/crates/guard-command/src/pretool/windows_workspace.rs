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
#[path = "windows_workspace_heredoc.rs"]
mod heredoc;
#[path = "windows_workspace_inherited_pythonpath.rs"]
mod inherited_pythonpath;
#[path = "windows_workspace_inline.rs"]
mod inline;
#[path = "windows_workspace_notes.rs"]
mod notes;
#[path = "windows_workspace_order.rs"]
mod order;
#[path = "windows_workspace_settings.rs"]
mod settings;
#[path = "windows_workspace_status.rs"]
mod status;
pub use files::FileStep;
use heredoc::{
    heredoc_after_list, heredoc_before_list, list_then_python, python_heredoc, python_then_list,
    workspace_relative,
};
use inherited_pythonpath::without_inherited_pythonpath;
pub(crate) use notes::without_notes;
pub use order::one_copy_runs;
pub use settings::carried_python_setting;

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
    /// `||`: runs only when the step before it failed. [`split_boxed`] reads
    /// it in front of a printed line, `true` and `:`.
    Or,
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
        /// The one folder of a `PYTHONPATH=<folder>` in front, which only
        /// [`split_boxed`] reads.
        python_path: Option<String>,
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
    /// The program the step starts: `git` or one of the [`syntax::READERS`].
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
        split_in(&marked, workspace, home, Reading::Boxed, true).filter(|chain| {
            !status::printed(chain)
                && !goes_on_after_a_fallback(chain)
                && !saves_beside_a_fallback(chain)
                && !files::starts_what_it_wrote(chain)
                && !files::saves_without_folder(chain)
        })
    })
}

/// Whether a list with a `||` saves a program's output. Nothing binds the
/// saved file until the run ends, so the list keeps its review.
fn saves_beside_a_fallback(chain: &Chain) -> bool {
    chain.steps.iter().any(|step| step.link == Link::Or)
        && chain
            .steps
            .iter()
            .any(|step| matches!(&step.action, Action::Run(run) if run.redirect.is_some()))
}

/// Whether a `&&` follows a `||`. In `a || echo b && c` the last step runs
/// after a failure too, and the proofs over the steps read `&&` as "only when
/// everything before it succeeded".
fn goes_on_after_a_fallback(chain: &Chain) -> bool {
    chain
        .steps
        .windows(2)
        .any(|pair| pair[0].link == Link::Or && pair[1].link == Link::And)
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
    if let Some(kept) = heredoc::without_hosts(command) {
        return Some(kept);
    }
    sandboxed_part(command).filter(|kept| !kept.is_empty())
}

#[path = "windows_workspace_groups.rs"]
mod groups;
#[path = "windows_workspace_parsing.rs"]
mod parsing;
#[path = "windows_workspace_roots.rs"]
mod roots;
#[path = "windows_workspace_syntax.rs"]
mod syntax;
use groups::{commands, items, Item};
use parsing::{listed, saved_status, split_in};
pub(super) use roots::admitted_root;
use roots::{admissible, directories_follow_the_plan, leaves_root_unchanged, within};
use syntax::{host_directory, plain, print, sandboxed_part};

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
#[path = "windows_workspace_read_only.rs"]
mod read_only_step;
pub use read_only_step::read_only_script;
#[path = "windows_workspace_run.rs"]
mod run_step;
#[path = "windows_workspace_save_target.rs"]
mod save_target;
pub(in crate::pretool) use save_target::existing_save_target;
#[path = "windows_workspace_scratch.rs"]
mod scratch;
pub use scratch::is_scratch_target;

#[path = "windows_workspace_reader.rs"]
pub mod reader_step;

#[cfg(test)]
#[path = "windows_workspace_control_tests.rs"]
mod control_tests;
#[cfg(test)]
#[path = "windows_workspace_heredoc_tests.rs"]
mod heredoc_tests;
#[cfg(test)]
#[path = "windows_workspace_runner_tests.rs"]
mod runner_tests;
#[cfg(test)]
#[path = "windows_workspace_tests.rs"]
mod tests;
