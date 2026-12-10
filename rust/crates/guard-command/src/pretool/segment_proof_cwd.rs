//! The verified directory of a `cd <dir> && ...` list, which the steps after
//! the `cd` are proven against.

use super::super::{directory_targets, executable_basename, PathContext};
use super::exact_safe_segment_with_context;
use crate::CanonicalCommandV1;

pub(in crate::pretool) fn verified_cwd_compound_context(
    model: &CanonicalCommandV1,
    context: PathContext<'_>,
) -> Option<String> {
    verified_cwd_list_context(model, context, false)
}

/// Like [`verified_cwd_compound_context`], but `sequence_after_cd` also admits
/// `cd <dir>; ...`. Only a caller whose executor resolves the directory itself
/// and runs nothing when it is gone may pass it: there a failed `cd` cannot
/// leave the rest running in the old directory as the shell would.
pub(in crate::pretool) fn verified_cwd_list_context(
    model: &CanonicalCommandV1,
    context: PathContext<'_>,
    sequence_after_cd: bool,
) -> Option<String> {
    cwd_list_context(model, context, sequence_after_cd, false, false)
}

/// Like [`verified_cwd_list_context`], but a `;` between later steps counts
/// too. Only a caller that runs the issued text with the resolved directory
/// as the sandbox's own may pass it: a step after a `;` runs there whatever
/// the `cd` did, so it cannot fall back to the session's directory as it
/// would in the user's shell, and that caller reads every path the step
/// names against the sandbox root as well as the `cd` target.
pub(in crate::pretool) fn sequenced_list_cwd_context(
    model: &CanonicalCommandV1,
    context: PathContext<'_>,
) -> Option<String> {
    cwd_list_context(model, context, true, false, true)
}

/// Like [`verified_cwd_compound_context`], but also admits a `cd` that climbs
/// out of the cwd, such as `cd .. && ls`. Only read-only steps may be proved
/// against it; see [`directory_targets::verified_climb_target`].
fn verified_read_cwd_compound_context(
    model: &CanonicalCommandV1,
    context: PathContext<'_>,
) -> Option<String> {
    cwd_list_context(model, context, false, true, false)
}

/// The directory the Git reads of a `cd <dir> && ...` list run in, for the
/// Git execution-context floor and the helper-configuration probe. Those
/// inspect a read where it runs; they authorize no step. A `cd` that climbs
/// out of the cwd, such as `cd ../app && git status`, counts when no later
/// step carries an effect of its own.
pub(in crate::pretool) fn git_read_cwd_compound_context(
    model: &CanonicalCommandV1,
    context: PathContext<'_>,
) -> Option<String> {
    verified_cwd_compound_context(model, context).or_else(|| {
        model
            .segments
            .iter()
            .skip(1)
            .all(|segment| !cwd_effectful_segment(segment))
            .then(|| verified_read_cwd_compound_context(model, context))
            .flatten()
    })
}

fn cwd_list_context(
    model: &CanonicalCommandV1,
    context: PathContext<'_>,
    sequence_after_cd: bool,
    climb: bool,
    sequence_between_steps: bool,
) -> Option<String> {
    let first = model.segments.first()?;
    if model.segments.len() < 2
        || first.executable.as_deref() != Some("cd")
        || !first.environment_names.is_empty()
        || first.pipeline_index != 0
        || !directory_targets::drive_targets_quoted(first)
        || !directory_targets::home_targets_unquoted(first)
        || model.segments[1..]
            .iter()
            .any(|segment| segment.executable.as_deref() == Some("cd"))
    {
        return None;
    }
    let [target] = first.arguments.as_slice() else {
        return None;
    };
    let cwd =
        directory_targets::quoted_brackets::verified_segment_cwd_target(first, target, context)
            .or_else(|| {
                climb
                    .then(|| {
                        directory_targets::verified_climb_target(target, context).or_else(|| {
                            directory_targets::notes::verified_note_directory_target(
                                target, context,
                            )
                        })
                    })
                    .flatten()
            })?;
    // A trailing report says how the run went: `; echo "<label>$?"`,
    // `; echo <label>`, `&& echo <label>`, `|| echo <label>`, or the two-armed
    // `&& echo <label> || echo <label>`. Each runs whatever the `cd` did, but
    // an `echo` of a label is all it runs, so it joins no work to the
    // directory the command started in and its separator is read as proved.
    let reported =
        super::super::contained_wrapper::trailing_report_steps(model, &model.segments, 1);
    for (index, pair) in model.segments.windows(2).enumerate() {
        // Parser spans count Unicode characters, not UTF-8 byte offsets.
        let length = pair[1].span.start.checked_sub(pair[0].span.end)?;
        let separator: String = model
            .normalized_text
            .chars()
            .skip(pair[0].span.end)
            .take(length)
            .collect();
        let separator = separator.trim();
        let allowed = if index == 0 {
            separator == "&&" || (sequence_after_cd && separator == ";")
        } else if index + 1 + reported >= model.segments.len() {
            // The step after this separator is part of the trailing report,
            // whose own shape was already read above.
            matches!(separator, ";" | "&&" | "||")
        } else if separator == ";" {
            sequence_between_steps
        } else {
            matches!(separator, "&&" | "|")
        };
        if !allowed {
            return None;
        }
    }
    Some(cwd)
}

/// The directory a leading `cd <dir>` names, read without the separator
/// shape [`verified_cwd_compound_context`] needs to prove the steps after it.
///
/// A `;` anywhere after the `cd` leaves those steps unproven, because a
/// failed `cd` would let the part after the `;` run in the directory the
/// command started in. The `cd` itself is not in doubt: it is the first thing
/// the list runs, it runs unconditionally, and a verified target neither
/// reads nor creates anything. Only that one step is answered here; nothing
/// after it is proved against the directory it names.
///
/// A target that climbs out of the cwd counts too, under the read screens
/// [`directory_targets::verified_climb_target`] applies. `cd ../other` is the
/// same single step as `cd /abs/other` or `cd ~/other`: it names a directory
/// and stops. Holding the climb to a linked worktree would make the rules a
/// user allowed cover `cd /abs/other && gh pr merge 1; gh pr view 1` while
/// the same command spelled `cd ../other` kept a review, for the one step
/// nobody doubts. The steps after it stay unproved either way, and the
/// write, Git write and contained-run routes keep the stricter proof.
pub(in crate::pretool) fn verified_leading_cd_target(
    model: &CanonicalCommandV1,
    context: PathContext<'_>,
) -> Option<String> {
    verified_cd_step_target(model.segments.first()?, context)
}

/// The directory a `cd <dir>` step names, judged on the step alone: one
/// target, no assignment beside it, at the head of its pipeline, and a
/// directory the read screens accept.
pub(in crate::pretool) fn verified_cd_step_target(
    first: &crate::CommandSegmentV1,
    context: PathContext<'_>,
) -> Option<String> {
    if first.executable.as_deref() != Some("cd")
        || !first.environment_names.is_empty()
        || first.pipeline_index != 0
        || !directory_targets::drive_targets_quoted(first)
        || !directory_targets::home_targets_unquoted(first)
    {
        return None;
    }
    // A redirection reaches the parser as an argument, so a `cd` that also
    // writes a file is not the single-target step this proves.
    let [target] = first.arguments.as_slice() else {
        return None;
    };
    directory_targets::quoted_brackets::verified_segment_cwd_target(first, target, context)
        .or_else(|| directory_targets::verified_climb_target(target, context))
        .or_else(|| directory_targets::notes::verified_note_directory_target(target, context))
}

/// `cd <dir> && <reads>`, then more of the same, with a read outside a group
/// proved in the directory that group leaves behind.
///
/// A later `cd` is absolute, so it names the same directory whether or not an
/// earlier group was a subshell. `||` does not start that `cd`: it skips the
/// `cd` when the step before it succeeds, and a later `&&` read would then
/// run in a directory this proof did not verify. A read after `;` or `||`
/// runs in whichever directory a `cd` that worked last left the shell in: a
/// failed `cd` or a closed subshell leaves the one before it. So the read is
/// proved where the command started and in every directory a `cd` entered.
pub(in crate::pretool) fn exact_safe_absolute_cd_chain(
    model: &CanonicalCommandV1,
    allow_git_helper_context: bool,
    context: PathContext<'_>,
) -> bool {
    if model.segments.len() < 2 || model.confidence != "exact" {
        return false;
    }
    let mut entered: Vec<String> = Vec::new();
    let mut index = 0usize;
    while index < model.segments.len() {
        if index > 0 && !reaches_segment(model, index) {
            return false;
        }
        if model.segments[index].executable.as_deref() == Some("cd") {
            let Some(cwd) = take_cd_chunk(model, allow_git_helper_context, context, &mut index)
            else {
                return false;
            };
            entered.push(cwd);
            continue;
        }
        let proved = |cwd: &str| {
            let there = PathContext {
                cwd: Some(cwd),
                ..context
            };
            read_in_context(model, index, allow_git_helper_context, there)
        };
        if !read_in_context(model, index, allow_git_helper_context, context)
            || !entered.iter().all(|cwd| proved(cwd))
        {
            return false;
        }
        index += 1;
    }
    !entered.is_empty()
}

/// `&&` or `;` may start an absolute `cd`. A read that is not a `cd` may also
/// follow `||`: that operator only chooses whether the read runs.
fn reaches_segment(model: &CanonicalCommandV1, index: usize) -> bool {
    let Some(operator) = separator_operator(model, index) else {
        return false;
    };
    if model.segments[index].executable.as_deref() == Some("cd") {
        matches!(operator.as_str(), "&&" | ";")
    } else {
        matches!(operator.as_str(), "&&" | "||" | ";")
    }
}

fn take_cd_chunk(
    model: &CanonicalCommandV1,
    allow_git_helper_context: bool,
    context: PathContext<'_>,
    index: &mut usize,
) -> Option<String> {
    let cd = &model.segments[*index];
    if !cd.environment_names.is_empty()
        || cd.pipeline_index != 0
        || !directory_targets::drive_targets_quoted(cd)
        || !directory_targets::home_targets_unquoted(cd)
    {
        return None;
    }
    let [target] = cd.arguments.as_slice() else {
        return None;
    };
    if *index > 0 && !std::path::Path::new(target).is_absolute() {
        return None;
    }
    let cwd = directory_targets::quoted_brackets::verified_segment_cwd_target(cd, target, context)?;
    let proved = PathContext {
        cwd: Some(&cwd),
        ..context
    };
    *index += 1;
    let mut reads = 0usize;
    while *index < model.segments.len()
        && model.segments[*index].executable.as_deref() != Some("cd")
    {
        // A `)` closes the subshell the `cd` ran in. The next command is back
        // in the directory the command started in, so it is not a read there.
        if separator_operator(model, *index).as_deref() != Some("&&")
            || gap_closes_subshell(model, *index)
        {
            break;
        }
        if !read_in_context(model, *index, allow_git_helper_context, proved) {
            return None;
        }
        reads += 1;
        *index += 1;
    }
    (reads > 0).then_some(cwd)
}

fn read_in_context(
    model: &CanonicalCommandV1,
    index: usize,
    allow_git_helper_context: bool,
    context: PathContext<'_>,
) -> bool {
    let segment = &model.segments[index];
    !cwd_effectful_segment(segment)
        && exact_safe_segment_with_context(model, segment, allow_git_helper_context, context)
        && segment.arguments.iter().all(|argument| {
            // An absent name inside a repository is still a safe read on its
            // own. Here the directory was chosen by `cd`, so the operand has
            // to be the file in that directory: `cat one.txt` after
            // `cd web` is not the `one.txt` that sits beside `web`.
            if argument.starts_with('-') {
                return true;
            }
            let path = std::path::Path::new(argument);
            let resolved = if path.is_absolute() {
                path.to_path_buf()
            } else {
                let Some(cwd) = context.cwd else {
                    return false;
                };
                std::path::Path::new(cwd).join(path)
            };
            resolved.is_file()
        })
}

fn gap_closes_subshell(model: &CanonicalCommandV1, index: usize) -> bool {
    let previous = &model.segments[index - 1];
    let next = &model.segments[index];
    let Some(length) = next.span.start.checked_sub(previous.span.end) else {
        return false;
    };
    model
        .normalized_text
        .chars()
        .skip(previous.span.end)
        .take(length)
        .any(|character| character == ')')
}

/// The control operator joining the segment at `index` to the one before it.
///
/// The gap between two segments keeps whatever brackets the text had, as in
/// `) && (` or `; } && {`. Brackets are not operators: the shape proof reads
/// each group's own list, and the directory model decides what a bracket does
/// to the directory. The `;` that ends a brace group's list goes with them,
/// because it terminates that list rather than joining the two groups.
fn separator_operator(model: &CanonicalCommandV1, index: usize) -> Option<String> {
    let previous = &model.segments[index - 1];
    let next = &model.segments[index];
    let length = next.span.start.checked_sub(previous.span.end)?;
    let gap: Vec<char> = model
        .normalized_text
        .chars()
        .skip(previous.span.end)
        .take(length)
        .collect();
    let mut operator = String::new();
    for (position, character) in gap.iter().enumerate() {
        match character {
            value if value.is_whitespace() => {}
            '(' | ')' | '{' | '}' => {}
            ';' if gap[position + 1..]
                .iter()
                .find(|value| !value.is_whitespace())
                == Some(&'}') => {}
            value => operator.push(*value),
        }
    }
    Some(operator)
}

/// The only multi-step mutation after a leading cd is a dependency link
/// with read-only peers. Keep the original directory until containment of
/// the entered directory has been established, then prove the stripped list.
pub(super) fn verified_cd_link_chain(
    model: &CanonicalCommandV1,
    context: PathContext<'_>,
) -> Option<(String, CanonicalCommandV1)> {
    let first = model.segments.first()?;
    if model.segments.len() < 3
        || first.executable.as_deref() != Some("cd")
        || first.path_overridden
        || !first.wrapper_chain.is_empty()
        || !model.segments[1..]
            .iter()
            .any(|segment| segment.executable.as_deref() == Some("ln"))
        || (1..model.segments.len()).any(|index| {
            !super::super::worktree_add::separator_between(model, index - 1, index).is_some_and(
                |separator| {
                    if index == 1 {
                        separator.trim() == "&&"
                    } else {
                        matches!(separator.trim(), "&&" | "|")
                    }
                },
            )
        })
    {
        return None;
    }
    let cwd = verified_cwd_compound_context(model, context)?;
    if !mutation_directory_stays_in_workspace(&cwd, context)
        && !link_directory_is_workspace_worktree(&cwd, context)
    {
        return None;
    }
    let mut rest = model.clone();
    rest.segments.remove(0);
    super::super::symlink_writes::link_chain(
        &rest,
        PathContext {
            cwd: Some(&cwd),
            ..context
        },
    )
    .then_some((cwd, rest))
}

pub(in crate::pretool) fn exact_safe_cwd_compound(
    model: &CanonicalCommandV1,
    allow_git_helper_context: bool,
    context: PathContext<'_>,
) -> bool {
    if let Some((cwd, rest)) = verified_cd_link_chain(model, context) {
        let there = PathContext {
            cwd: Some(&cwd),
            ..context
        };
        return rest.segments.iter().all(|segment| {
            exact_safe_segment_with_context(&rest, segment, allow_git_helper_context, there)
        });
    }
    let writes = model.segments.len() == 2
        && matches!(
            model.segments[1].executable.as_deref(),
            Some("cp" | "mkdir" | "touch" | "mv" | "ln" | "rm" | "rustfmt")
        );
    let cwd = if writes {
        verified_cwd_compound_context(model, context)
    } else {
        verified_read_cwd_compound_context(model, context)
    };
    let Some(cwd) = cwd else {
        return false;
    };
    if writes {
        // `rm` and `ln` delete or publish a path, and `rustfmt` rewrites
        // source in place. Re-anchoring them is safe only inside the original
        // workspace or a linked worktree of it. `cd ~` and `cd /tmp` must not
        // become the new write boundary. rustfmt's own proof then reads the
        // toolchain files above the new directory, which is where rustup
        // looks for them.
        if matches!(
            model.segments[1].executable.as_deref(),
            Some("ln" | "rm" | "rustfmt")
        ) && !mutation_directory_stays_in_workspace(&cwd, context)
        {
            return false;
        }
        // A verified successful cd has no filesystem side effects. Reuse the
        // standalone mutation proof without admitting a later write chain.
        let mut operation = model.clone();
        operation.segments = vec![model.segments[1].clone()];
        return exact_safe_segment_with_context(
            &operation,
            &operation.segments[0],
            false,
            crate::pretool::PathContext {
                literal_words: &[],
                guard_home: context.guard_home,
                home_dir: context.home_dir,
                cdpath_unset: context.cdpath_unset,
                rustup_override_absent: context.rustup_override_absent,
                go_toolchain_inert: context.go_toolchain_inert,
                cargo_config_inert: context.cargo_config_inert,
                cargo_compiler_inert: context.cargo_compiler_inert,
                npm_config_inert: context.npm_config_inert,
                pip_config_inert: context.pip_config_inert,
                python_environment_inert: context.python_environment_inert,
                perl_environment_inert: context.perl_environment_inert,
                shell_home_matches: context.shell_home_matches,
                ripgrep_config_absent: context.ripgrep_config_absent,
                gem_config_absent: context.gem_config_absent,
                http_config_absent: context.http_config_absent,
                openssl_config_absent: context.openssl_config_absent,
                ffreport_absent: context.ffreport_absent,
                psql_environment: context.psql_environment,
                cwd: Some(&cwd),
                creates_nothing: false,
            },
        );
    }
    model.segments[1..].iter().all(|segment| {
        !cwd_effectful_segment(segment)
            && exact_safe_segment_with_context(
                model,
                segment,
                allow_git_helper_context,
                crate::pretool::PathContext {
                    literal_words: &[],
                    guard_home: context.guard_home,
                    home_dir: context.home_dir,
                    cdpath_unset: context.cdpath_unset,
                    rustup_override_absent: context.rustup_override_absent,
                    go_toolchain_inert: context.go_toolchain_inert,
                    cargo_config_inert: context.cargo_config_inert,
                    cargo_compiler_inert: context.cargo_compiler_inert,
                    npm_config_inert: context.npm_config_inert,
                    pip_config_inert: context.pip_config_inert,
                    python_environment_inert: context.python_environment_inert,
                    perl_environment_inert: context.perl_environment_inert,
                    shell_home_matches: context.shell_home_matches,
                    ripgrep_config_absent: context.ripgrep_config_absent,
                    gem_config_absent: context.gem_config_absent,
                    http_config_absent: context.http_config_absent,
                    openssl_config_absent: context.openssl_config_absent,
                    ffreport_absent: context.ffreport_absent,
                    psql_environment: context.psql_environment,
                    cwd: Some(&cwd),
                    creates_nothing: context.creates_nothing,
                },
            )
    })
}

/// Whether `segment` carries an effect the generic branch must not admit:
/// its executable is one of the effectful names below, or its own proof is
/// one of the few that authorize an effect for a program whose other shapes
/// only read.
fn cwd_effectful_segment(segment: &crate::CommandSegmentV1) -> bool {
    if cwd_effectful_executable(segment.executable.as_deref()) {
        return true;
    }
    let words: Vec<&str> = segment.arguments.iter().map(String::as_str).collect();
    match segment.executable.as_deref() {
        // `docker ps` and the other listings read; `docker start` and
        // `docker container start` run an existing container again.
        Some("docker") => super::super::docker_start::start_shaped(&words),
        // `hol-guard dashboard` starts Guard's daemon and opens a browser.
        Some("hol-guard") => words.contains(&"dashboard"),
        _ => false,
    }
}

/// Executables a verified `cd` compound keeps out of its generic branch.
///
/// Every later step of the compound is proven again against the verified
/// directory, so a program the proof admits there has already been read as
/// safe in that directory. Naming the readers a second time only meant that a
/// reader this module had not listed - `pip list`, `npm ls`, `docker ps`,
/// `awk`, `file`, `realpath` - lost a proof it had standalone and became an
/// approval row. The names below are the ones whose own proofs can authorize
/// an effect rather than a read: a path written, a process stopped, a server
/// started, or a shell variable the later steps inherit. Mutations keep the
/// narrower two-segment handling above, which bounds the write to the
/// workspace; they must not ride the generic branch.
fn cwd_effectful_executable(executable: Option<&str>) -> bool {
    matches!(
        executable,
        Some(
            "cd" | "cp"
                | "mktemp"
                | "mkdir"
                | "touch"
                | "mv"
                | "ln"
                | "rm"
                | "dd"
                | "rustfmt"
                | "pkill"
                | "pg_ctl"
                | "export"
                | "set"
                | "unset"
                // `--output`, `--remote-name` and `--dump-header` write what
                // curl fetched into the directory the `cd` named.
                | "curl"
        )
    )
}

/// Executables a verified `cd` compound may run beside the directory change.
///
/// Membership narrows; it never admits. Every caller pairs this with the
/// segment proof for the same program, so a name here still has to prove its
/// own arguments open nothing. A program whose segment proof exists but whose
/// name is missing here is refused for the name alone, so the spellings that
/// read the way `grep` and `rg` do belong beside them.
pub(in crate::pretool) fn cwd_read_executable(executable: Option<&str>) -> bool {
    if executable.is_some_and(|name| {
        super::super::digest_reads::digest_program(name)
            || super::super::media_reads::media_program(name)
            || name == "openssl"
            // The text filters carry their own argument proof, which opens a
            // file operand only through the same read screen `cat` takes, so
            // the set is named once beside that proof rather than repeated
            // here where it drifted out of step with it.
            || super::super::stdin_filters::text_filter_program(name)
    }) {
        return true;
    }
    matches!(
        executable,
        Some(
            "pwd"
                | "true"
                | "echo"
                | "printf"
                | "which"
                | "whence"
                | "whoami"
                | "uname"
                | "date"
                | "sleep"
                | "uptime"
                | "pgrep"
                | "ps"
                | "lsof"
                | "pg_isready"
                | "psql"
                | "ls"
                | "cat"
                | "base64"
                | "base32"
                | "stat"
                // `file` names the type of the files it is given. Its
                // argument proof refuses `-C`, `-m` and `-f` and opens each
                // operand only through the read screen `cat` takes.
                | "file"
                | "test"
                | "["
                | "find"
                | "head"
                | "tail"
                | "git"
                | "gh"
                | "jq"
                | "wc"
                | "od"
                | "rg"
                | "grep"
                | "egrep"
                | "fgrep"
                | "fd"
                | "tree"
                | "dirname"
                | "basename"
                | "sed"
                // `awk` reads a program, not a file to write: its screen
                // refuses `system`, `getline`, the environment arrays and
                // every pipe or redirect the program could spell.
                | "awk"
                // `numfmt` rewrites the numbers it is handed and opens no
                // file at all.
                | "numfmt"
                | "du"
                | "df"
                | "diff"
                | "cmp"
        )
    )
}

/// The command from its only `cd` onward, when everything before that `cd`
/// is a proven read that neither depends on nor changes the directory or Git
/// state the rest reads. `ls /tmp/a && cd /tmp/a/app && git status` and
/// `sleep 30; cd /tmp/a/app && git status` then get the same decision as
/// `cd /tmp/a/app && git status`: after `;` the `cd` runs whatever the prefix
/// returned, and the rest still runs only once it succeeded. A fallback such as
/// `ls /tmp/a/x || echo none; cd /tmp/a/app && git status` is the same. The prefix keeps its
/// own proof against the original directory; Git segments stay out of it so
/// the Git execution floor always sees every Git read with its directory.
pub(in crate::pretool) fn after_read_prefix(
    model: &CanonicalCommandV1,
    context: PathContext<'_>,
) -> Option<CanonicalCommandV1> {
    if model.confidence != "exact" || model.path_overridden || !model.wrapper_chain.is_empty() {
        return None;
    }
    let mut changes = model
        .segments
        .iter()
        .enumerate()
        .filter(|(_, segment)| segment.executable.as_deref() == Some("cd"));
    let (start, _) = changes.next()?;
    if start == 0 || changes.next().is_some() {
        return None;
    }
    for (index, pair) in model.segments[..=start].windows(2).enumerate() {
        let length = pair[1].span.start.checked_sub(pair[0].span.end)?;
        let separator: String = model
            .normalized_text
            .chars()
            .skip(pair[0].span.end)
            .take(length)
            .collect();
        // A `||` inside the prefix only picks which proven read runs. Right
        // before the `cd` it would group as `(<prefix> || cd <dir>) && <rest>`
        // and run the rest in the starting folder, and a `|` there runs the
        // `cd` in a subshell.
        let last = index + 2 == start + 1;
        let separator = separator.trim();
        if (last && matches!(separator, "|" | "||"))
            || !matches!(separator, "&&" | "|" | ";" | "||")
        {
            return None;
        }
    }
    let proven = model.segments[..start].iter().all(|segment| {
        segment.environment_names.is_empty()
            && segment.wrapper_chain.is_empty()
            && !segment.path_overridden
            // `$((PATH=10))` assigns as it expands, which the steps after the
            // `cd` would see.
            && !super::super::shell_arithmetic::arithmetic_assigns(&segment.text)
            && segment
                .executable
                .as_deref()
                .is_some_and(|executable| executable_basename(executable) != "git")
            && cwd_read_executable(segment.executable.as_deref())
            && exact_safe_segment_with_context(model, segment, false, context)
    });
    if !proven {
        return None;
    }
    let mut rest = model.clone();
    rest.segments = model.segments[start..].to_vec();
    Some(rest)
}

/// `ln`, `rm` and `rustfmt` may follow `cd` only when the new directory is the original
/// workspace, a directory inside it, or a linked worktree of the same
/// repository. A session whose directory is the home, or a directory that
/// contains the home, has no workspace boundary. `cd ~` and `cd /tmp` must
/// not become the new write boundary.
fn mutation_directory_stays_in_workspace(cwd: &str, context: PathContext<'_>) -> bool {
    let Some(original) = context
        .cwd
        .and_then(|root| std::fs::canonicalize(root).ok())
    else {
        return false;
    };
    // Both sides in the same canonical spelling: on Windows the canonical
    // workspace carries the `\\?\` prefix the `cd` target as written lacks,
    // so a literal comparison would never find the target inside it.
    let target = std::path::Path::new(cwd);
    let Some(target) = target
        .is_absolute()
        .then(|| std::fs::canonicalize(target).ok())
        .flatten()
    else {
        return false;
    };
    let target = target.as_path();
    let home = context
        .home_dir
        .and_then(|home| std::fs::canonicalize(home).ok());
    let Some(home) = home else {
        return false;
    };
    if home.starts_with(target) || home.starts_with(&original) {
        return false;
    }
    target.starts_with(&original)
        || super::super::worktree_writes::same_repository_worktree(&original, target)
}

/// A dependency link may also be made in a linked worktree of a repository
/// kept inside the session folder: a session opened on a folder of checkouts
/// shares one checkout's dependencies with its sibling worktree.
fn link_directory_is_workspace_worktree(cwd: &str, context: PathContext<'_>) -> bool {
    let canonical = |path: &str| std::fs::canonicalize(path).ok();
    let (Some(original), Some(target)) = (context.cwd.and_then(canonical), canonical(cwd)) else {
        return false;
    };
    let home = context.home_dir.and_then(canonical);
    home.is_some_and(|home| !home.starts_with(&original) && !home.starts_with(&target))
        && super::super::worktree_writes::worktree_of_repository_under(&original, &target)
}

#[cfg(test)]
#[path = "segment_proof_cwd_filter_tests.rs"]
mod filter_tests;

#[cfg(test)]
#[path = "segment_proof_cwd_rustfmt_tests.rs"]
mod rustfmt_tests;
