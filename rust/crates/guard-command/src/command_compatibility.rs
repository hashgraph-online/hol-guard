//! Bounded attribution for catalog rules without a declarative matcher.
//!
//! This is an admission boundary, not a claim that Python's context-sensitive
//! classifiers have all been translated. A relevant unsupported form produces
//! owned uncertainty; an invalid canonical model fails the whole evaluation.
//! Neither outcome may be interpreted as an empty successful observation set.

use crate::{CanonicalCommandV1, CommandSegmentV1};
use std::collections::BTreeMap;
use std::time::Instant;

#[path = "command_compatibility/catalog.rs"]
mod catalog;
#[path = "command_compatibility/data_file_setting.rs"]
pub(crate) mod data_file_setting;
#[path = "command_compatibility/domains.rs"]
mod domains;
#[path = "command_compatibility/environment.rs"]
pub(crate) mod environment;
#[path = "command_compatibility/git.rs"]
mod git;
#[path = "command_compatibility/git_entered.rs"]
mod git_entered;
#[path = "command_compatibility/github.rs"]
mod github;
#[path = "command_compatibility/kubernetes_payloads.rs"]
mod kubernetes_payloads;
#[path = "command_compatibility/parameter_operator.rs"]
mod parameter_operator;
#[path = "command_compatibility/settles.rs"]
mod settles;

pub use catalog::compatibility_rule_ids;
pub(crate) use domains::docker_segment_settles_uncertainty;
pub(crate) use environment::{
    code_or_redirect_environment_name, credential_routing_environment_name, plain_printed_name,
};
pub(crate) use git::{
    canonical_subcommand as canonical_git_subcommand,
    checkout_index_writes_work_tree_only as git_checkout_index_writes_work_tree_only,
    command_index as git_command_index,
    repository_routes_verified as git_repository_routes_verified,
    rooted_hooks_inert as git_rooted_hooks_inert,
    runs_configured_program as git_runs_configured_program,
};
pub(crate) use kubernetes_payloads::prints_no_secret as kubernetes_prints_no_secret;
pub(crate) use settles::segment_settles_uncertainty;

/// Whether `name` changes nothing about how the Git command it prefixes runs:
/// an inert output or locale setting, or the commit identity.
pub(crate) fn inert_git_environment_name(name: &str) -> bool {
    environment::inert_environment_name(name) || environment::git_identity_environment_name(name)
}

pub(crate) fn github_arguments_are_read_only(arguments: &[String], text: &str) -> bool {
    github::arguments_are_read_only(arguments, text)
}

/// A `gh --repo` value that names a GitHub repository as `owner/name`.
pub(crate) fn github_repository_selector(value: &str) -> bool {
    github::repository_selector(value)
}

pub(crate) fn git_inspection_arguments<'a>(
    arguments: &'a [String],
    context: crate::pretool::PathContext<'_>,
) -> Option<&'a [String]> {
    git::inspection_arguments(arguments, context)
}

/// The directory Git resolves a bare pathspec against: the last `-C` an
/// admitted read routes through, or the shell's own working directory.
pub(crate) fn git_operand_directory(
    arguments: &[String],
    context: crate::pretool::PathContext<'_>,
) -> Option<std::path::PathBuf> {
    git::read_operand_directory(arguments, context)
}

/// Whether a `symbolic-ref` form only prints where a symbolic ref points. A
/// second operand writes that ref instead.
pub(crate) fn git_symbolic_ref_read(rest: &[String]) -> bool {
    git::symbolic_ref_read(rest)
}

/// Whether a `check-mailmap` form reads only the repository's own mailmap.
pub(crate) fn git_mailmap_read(rest: &[String]) -> bool {
    git::mailmap_read(rest)
}

/// Whether an `interpret-trailers` form only filters the message on its stdin.
pub(crate) fn git_trailers_read(rest: &[String]) -> bool {
    git::trailers_read(rest)
}

/// `origin` followed by quiet/prune flags and simple named refs.
pub(crate) fn git_fetch_origin_shaped(arguments: &[String]) -> bool {
    git::fetch_origin_shaped(arguments)
}

/// A refresh whose operands the proof can follow, reported as whether it
/// reaches every configured remote. `None` is a refresh the proof cannot
/// follow at all.
pub(crate) fn git_fetch_every_remote(arguments: &[String]) -> Option<bool> {
    git::fetch_reach(arguments)
}

/// The arguments after leading `-C` routes that stay within the workspace,
/// whatever the subcommand. Remote and worktree proofs start from here.
pub(crate) fn git_routed_arguments<'a>(
    arguments: &'a [String],
    context: crate::pretool::PathContext<'_>,
) -> Option<&'a [String]> {
    git::routed_arguments(arguments, context)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompatibilityMatch {
    pub rule_id: &'static str,
    pub segment_indexes: Vec<usize>,
    pub uncertainty: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompatibilityPermissionMatch {
    pub permission_id: &'static str,
    pub segment_indexes: Vec<usize>,
    pub uncertainty: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompatibilityObservations {
    pub rule_matches: Vec<CompatibilityMatch>,
    pub permission_matches: Vec<CompatibilityPermissionMatch>,
}

impl CompatibilityObservations {
    fn rule(&mut self, rule_id: &'static str, index: usize, uncertainty: bool) {
        self.rule_matches.push(CompatibilityMatch {
            rule_id,
            segment_indexes: vec![index],
            uncertainty,
        });
    }

    fn permission(&mut self, permission_id: &'static str, index: usize, uncertainty: bool) {
        self.permission_matches.push(CompatibilityPermissionMatch {
            permission_id,
            segment_indexes: vec![index],
            uncertainty,
        });
    }

    fn mark_uncertain(&mut self, segments: &[usize]) {
        let steered = |indexes: &[usize]| indexes.iter().any(|index| segments.contains(index));
        for item in &mut self.rule_matches {
            item.uncertainty |= steered(&item.segment_indexes);
        }
        for item in &mut self.permission_matches {
            item.uncertainty |= steered(&item.segment_indexes);
        }
    }

    fn normalize(&mut self) {
        let mut rules: BTreeMap<&'static str, (Vec<usize>, bool)> = BTreeMap::new();
        for item in self.rule_matches.drain(..) {
            let value = rules.entry(item.rule_id).or_default();
            value.0.extend(item.segment_indexes);
            value.1 |= item.uncertainty;
        }
        self.rule_matches = rules
            .into_iter()
            .map(|(rule_id, (mut indexes, uncertainty))| {
                indexes.sort_unstable();
                indexes.dedup();
                CompatibilityMatch {
                    rule_id,
                    segment_indexes: indexes,
                    uncertainty,
                }
            })
            .collect();
        let mut permissions: BTreeMap<&'static str, (Vec<usize>, bool)> = BTreeMap::new();
        for item in self.permission_matches.drain(..) {
            let value = permissions.entry(item.permission_id).or_default();
            value.0.extend(item.segment_indexes);
            value.1 |= item.uncertainty;
        }
        self.permission_matches = permissions
            .into_iter()
            .map(|(permission_id, (mut indexes, uncertainty))| {
                indexes.sort_unstable();
                indexes.dedup();
                CompatibilityPermissionMatch {
                    permission_id,
                    segment_indexes: indexes,
                    uncertainty,
                }
            })
            .collect();
    }
}

/// Whether the canonical model is exact enough for structured observation.
/// Commands the parser cannot represent have no attributable segment evidence;
/// their intrinsic floor stays authoritative instead of an observation error.
pub(crate) fn compatibility_model_supported(command: &CanonicalCommandV1) -> bool {
    command.confidence == "exact"
        && command.uncertainty_reason.is_none()
        && !command.segments.is_empty()
        && !command.path_overridden
        && command
            .wrapper_chain
            .iter()
            .all(|wrapper| matches!(wrapper.as_str(), "sudo" | "timeout"))
}

fn deadline_check(deadline: Option<Instant>) -> Result<(), &'static str> {
    if deadline.is_some_and(|limit| Instant::now() >= limit) {
        Err("native_command_compatibility_deadline")
    } else {
        Ok(())
    }
}

pub(crate) fn basename(segment: &CommandSegmentV1) -> String {
    let value = segment.executable.as_deref().unwrap_or("");
    let basename = value.rsplit(['/', '\\']).next().unwrap_or(value);
    let name = crate::command_ascii_comparison::lowercase_for_ascii_comparison(basename);
    name.strip_suffix(".exe")
        .or_else(|| name.strip_suffix(".cmd"))
        .unwrap_or(&name)
        .to_owned()
}

/// A code-loading setting makes any program run other code, and a credential
/// name swaps whose authority it runs with, as `env NAME=` already does.
/// Neither is a reviewable steer of that program.
fn assignment_prefix_is_unsupported(segment: &CommandSegmentV1) -> bool {
    use crate::pretool::generic::inert_tool_settings::inert_tool_setting;
    use crate::pretool::quiet_setting;
    use data_file_setting::data_file_path_setting;
    segment.environment_names.iter().any(|name| {
        environment::credential_routing_environment_name(name)
            || (environment::code_loading_environment_name(name)
                && !prefix_values_pass(segment, name, inert_tool_setting)
                && !prefix_values_pass(segment, name, data_file_path_setting)
                && !prefix_values_pass(segment, name, quiet_setting))
    })
}

/// A build or test setting whose value passed the closed screen in
/// [`crate::pretool::generic::inert_tool_settings`].
///
/// `GOFLAGS`, `RUSTFLAGS`, `RUSTDOCFLAGS` and `PYTEST_ADDOPTS` are spelled
/// like loader settings, so the fragment test above refuses them although a
/// screened value names no program: it only chooses how the run reports, how
/// often it repeats or which lint it refuses. Refusing them left the command
/// no reviewable form at all, because the rescue below this error reads only
/// an uncertain command, so `GOFLAGS=-count=1 go test ./...` blocked outright
/// while the same run without the prefix passed. A value the screen does not
/// hold (`-toolexec=./x`, `-Clinker=./ld`, `-pevil`) still fails here.
///
/// Only the prefix the shell applies to the run is read, and every assignment
/// of the name in it has to pass. A word spelled like the setting after the
/// program is an argument to that program, not the setting in effect, and a
/// second assignment of the same name is the value the run actually gets, so
/// reading either as the screened one would clear
/// `GOFLAGS=-v GOFLAGS=-toolexec=./x go test ./...` on the strength of a value
/// the run never sees.
///
/// A `*_PATH` setting naming one data file passes the same way; see
/// [`data_file_setting`]. So does a value that only quiets a program, such as
/// `GIT_PAGER=cat` or `NODE_OPTIONS=--max-old-space-size=4096`; see
/// [`crate::pretool::quiet_setting`].
fn prefix_values_pass(
    segment: &CommandSegmentV1,
    name: &str,
    pass: fn(&str, &str) -> bool,
) -> bool {
    let prefix = crate::command_tokens::leading_environment(&segment.tokens).1;
    let mut values = segment.tokens[..prefix.min(segment.tokens.len())]
        .iter()
        .filter_map(|token| {
            token
                .strip_prefix(name)
                .and_then(|rest| rest.strip_prefix('='))
        })
        .peekable();
    values.peek().is_some() && values.all(|value| pass(name, value))
}

/// A list item such as `OUT=build/report.json` only sets shell variables, so
/// it runs no program to attribute. That holds while every value is literal,
/// since an expansion such as `${GIT_DIR:=x}` sets another variable, and every
/// name is inert or ordinary. A variable the session already exported passes
/// its new value to later commands, so a name that steers the shell, lookup,
/// loading, configuration, credentials, the trust anchor or the endpoint of
/// a later fetch keeps the evaluation failure.
pub(crate) fn sets_ordinary_variables(segment: &CommandSegmentV1) -> bool {
    !segment.environment_names.is_empty()
        && segment.tokens.len() == segment.environment_names.len()
        && segment.arguments.is_empty()
        && segment.wrapper_chain.is_empty()
        && ((expands_nothing(&segment.text)
            && segment.environment_names.iter().all(|name| {
                crate::pretool::generic::chain_literals::shell_variable::ordinary_variable_setting(
                    name,
                )
            }))
            || crate::pretool::generic::chain_literals::shell_variable::saves_exit_status(
                segment.text.trim(),
            ))
}

/// A list item such as `GH_PAGER=cat` or `GIT_EDITOR=true`, whose every value
/// only quiets a later program. The same words in front of that program are
/// already read this way, and on their own they reach it only when the session
/// had exported the name, so the item steers nothing.
fn sets_quiet_variables(segment: &CommandSegmentV1) -> bool {
    segment.executable.is_none()
        && !segment.environment_names.is_empty()
        && segment.tokens.len() == segment.environment_names.len()
        && segment.arguments.is_empty()
        && segment.wrapper_chain.is_empty()
        && expands_nothing(&segment.text)
        && segment
            .environment_names
            .iter()
            .all(|name| prefix_values_pass(segment, name, crate::pretool::quiet_setting))
}

/// `GH_REPO=owner/name gh pr view 11` names the repository a read asks about,
/// as `--repo owner/name` does. A write keeps the uncertainty: the setting is
/// easy to miss beside the change it redirects.
fn names_repository_to_read(segment: &CommandSegmentV1) -> bool {
    basename(segment) == "gh"
        && github::arguments_are_read_only(&segment.arguments, &segment.text)
        && prefix_values_pass(segment, "GH_REPO", |_, value| {
            github::repository_selector(value)
        })
}

/// Whether `text` holds no expansion or substitution: every `$` and backtick
/// sits inside single quotes or after a backslash, or opens an ANSI-C word.
/// `$'…'` is single-quoted text with its escapes written out, so `x=$'a'`
/// sets the same literal `x='a'` does; refusing it left the bare assignment an
/// evaluation failure with no approval to give.
fn expands_nothing(text: &str) -> bool {
    let characters: Vec<char> = text.chars().collect();
    let (mut index, mut double) = (0, false);
    while index < characters.len() {
        match characters[index] {
            '\\' => index += 1,
            '\'' if !double => {
                let Some(close) = characters[index + 1..].iter().position(|c| *c == '\'') else {
                    return false;
                };
                index += 1 + close;
            }
            '"' => double = !double,
            '$' if !double && characters.get(index + 1) == Some(&'\'') => {
                let Some((_, close)) = crate::parser_segments::ansi_c_word(&characters, index)
                else {
                    return false;
                };
                index = close;
            }
            '$' | '`' => return false,
            _ => {}
        }
        index += 1;
    }
    !double
}

/// A list item such as `status=$?` or `dir=$ROOT` binds a name to another
/// parameter's value. Plain `$NAME`, `${NAME}` and the special parameters
/// expand to text and run nothing, so the item still runs no program. It is
/// not literal, so it is no proof of its own: it reaches the compatibility
/// pass instead of failing it. Command substitution, arithmetic, subscripts
/// and the `${...}` operator forms can run code or set other names, and a
/// read of a steering name such as `$GIT_DIR` carries that setting into an
/// ordinary one, so any of them keeps the evaluation failure.
fn binds_plain_parameters(segment: &CommandSegmentV1) -> bool {
    !segment.environment_names.is_empty()
        && segment.tokens.len() == segment.environment_names.len()
        && segment.arguments.is_empty()
        && segment.wrapper_chain.is_empty()
        && plain_parameter_expansions(&segment.text)
        && segment.environment_names.iter().all(|name| {
            crate::pretool::generic::chain_literals::shell_variable::ordinary_variable_setting(name)
        })
}

/// Names the shell keeps for a directory or the account it runs as. Setting
/// one steers where programs look, so they are not ordinary names, but
/// reading one only copies a path or a user name into an ordinary variable.
/// `P=$PWD` on its own line used to fail the evaluation and block with no
/// approval to give.
fn readable_location_name(name: &str) -> bool {
    matches!(
        name,
        "PWD" | "OLDPWD" | "HOME" | "TMPDIR" | "USER" | "LOGNAME"
    )
}

fn plain_parameter_expansions(text: &str) -> bool {
    let characters: Vec<char> = text.chars().collect();
    let name = |character: &char| *character == '_' || character.is_ascii_alphanumeric();
    let special = |character: &char| {
        character.is_ascii_digit() || matches!(character, '?' | '#' | '$' | '!' | '-' | '@' | '*')
    };
    let mut index = 0;
    while index < characters.len() {
        match characters[index] {
            '`' => return false,
            '\\' => index += 2,
            // Literal-only ANSI-C assignments are handled by expands_nothing.
            // This separate parameter proof must not skip quoted spans.
            '$' => {
                let rest = &characters[index + 1..];
                let braced = rest.first() == Some(&'{');
                let inner = &rest[usize::from(braced)..];
                let length = match inner.first() {
                    // `${10}` names the tenth positional parameter; unbraced,
                    // `$10` is `$1` followed by a literal `0`.
                    Some(character) if braced && character.is_ascii_digit() => {
                        inner.iter().take_while(|c| c.is_ascii_digit()).count()
                    }
                    Some(character) if special(character) => 1,
                    Some(character) if name(character) => {
                        let length = inner.iter().take_while(|c| name(c)).count();
                        let referenced: String = inner[..length].iter().collect();
                        if !(crate::pretool::generic::chain_literals::shell_variable::ordinary_variable_setting(&referenced)
                            || readable_location_name(&referenced))
                        {
                            return false;
                        }
                        length
                    }
                    _ => return false,
                };
                // A string operator such as `${PWD//\//_}` only reshapes the
                // text the variable holds (see `parameter_operator`).
                let length = if braced && inner.get(length) != Some(&'}') {
                    let Some(operator) = parameter_operator::length(&inner[length..]) else {
                        return false;
                    };
                    length + operator
                } else {
                    length
                };
                index += 1 + length + 2 * usize::from(braced);
            }
            _ => index += 1,
        }
    }
    true
}

pub fn compatibility_observations(
    command: &CanonicalCommandV1,
    deadline: Option<Instant>,
) -> Result<CompatibilityObservations, &'static str> {
    compatibility_observations_with_context(
        command,
        deadline,
        crate::pretool::PathContext::default(),
    )
}

pub fn compatibility_observations_with_context(
    command: &CanonicalCommandV1,
    deadline: Option<Instant>,
    context: crate::pretool::PathContext<'_>,
) -> Result<CompatibilityObservations, &'static str> {
    compatibility_observations_in(command, deadline, context, None)
}

/// [`compatibility_observations_with_context`] with the execution
/// environment the command inherits, for proofs that run a metadata probe.
pub(crate) fn compatibility_observations_in(
    command: &CanonicalCommandV1,
    deadline: Option<Instant>,
    context: crate::pretool::PathContext<'_>,
    environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
) -> Result<CompatibilityObservations, &'static str> {
    deadline_check(deadline)?;
    if command.normalized_text.len() > 32_768
        || command.segments.len() > 128
        || command.segments.iter().any(|segment| {
            segment.tokens.len() > 2_048
                || segment.arguments.len() > 2_048
                || segment.text.len() > 32_768
                || segment
                    .executable
                    .as_ref()
                    .is_some_and(|value| value.len() > 32_768)
        })
        || command
            .segments
            .iter()
            .map(|segment| segment.tokens.len())
            .sum::<usize>()
            > 2_048
        || command
            .segments
            .iter()
            .map(|segment| segment.arguments.len())
            .sum::<usize>()
            > 2_048
        || command
            .segments
            .iter()
            .flat_map(|segment| &segment.tokens)
            .map(String::len)
            .sum::<usize>()
            > 32_768
        || command
            .segments
            .iter()
            .flat_map(|segment| &segment.arguments)
            .map(String::len)
            .sum::<usize>()
            > 32_768
    {
        return Err("native_command_compatibility_limit");
    }
    if !compatibility_model_supported(command) {
        return Err("native_command_compatibility_model_unsupported");
    }
    let mut result = CompatibilityObservations::default();
    let mut steered = Vec::new();
    // Native proofs run a segment after a verified leading `cd` in the
    // directory it enters, so their results are looked up there too.
    let entered = git_entered::Entered::new(command, context);
    // Set once a list item assigns a non-inert shell variable, which every
    // later command inherits when the session had already exported it.
    let mut assigned = false;
    // Whether every such list item named only a lowercase shell variable that
    // Git never reads (`dir=`, `out_dir=`). Git's own settings, the proxy
    // names curl reads and the names a shell ties to its state stay steering.
    let mut git_blind = true;
    // The same, also counting a plain capitalised name (`REF=`). One the
    // session already exported reaches every hook and credential helper Git
    // starts, which read any name they like, so it is ignored only before a
    // Git read that starts neither.
    let mut read_blind = true;
    let mut github_blind = true;
    for (index, segment) in command.segments.iter().enumerate() {
        deadline_check(deadline)?;
        // The GitHub CLI reads its own settings under capitalised names of
        // their own family, so it never sees a plain name (`n=11`, `PR=11`).
        // `PR=11 gh pr view` and `export PR=11; gh pr view` are read that way
        // already. Without this the weaker `PR=11; gh pr view` stays uncertain,
        // and a permission with no rule turns that into a block no approval
        // can answer.
        if assigned
            && !match basename(segment).as_str() {
                "git" => git_blind || read_blind && git::starts_no_user_program(&segment.arguments),
                "gh" => github_blind,
                _ => false,
            }
        {
            steered.push(index);
        }
        let quiet = sets_quiet_variables(segment);
        if (segment.executable.is_none()
            && !(quiet || sets_ordinary_variables(segment) || binds_plain_parameters(segment)))
            || segment.path_overridden
            || segment
                .wrapper_chain
                .iter()
                .any(|wrapper| !matches!(wrapper.as_str(), "sudo" | "timeout"))
            || segment.text.contains('\0')
            || segment.arguments.iter().any(|value| value.contains('\0'))
        {
            return Err("native_command_compatibility_context_unsupported");
        }
        // Inert names (`CI`, `LANG`, `LC_*`) do not steer, so the segment
        // keeps the same permission decision as the unprefixed command.
        // A loader, compiler or credential name is not a reviewable prefix: it
        // runs other code or another identity, so the context is unsupported.
        // Every other non-inert name (`GIT_DIR=`, `GH_HOST=`, `PORT=`) stays
        // uncertainty. It takes the owners' floor and
        // no permission can allow it, without turning the evaluation into a
        // failure that would hide a disabled permission.
        // A list item that only sets ordinary shell variables was judged above
        // by names a program reads, not by the fragment in `SSH_OPTS`.
        if assignment_prefix_is_unsupported(segment)
            && !(segment.executable.is_none() && sets_ordinary_variables(segment))
        {
            return Err("native_command_compatibility_context_unsupported");
        }
        // The commit identity only names who Git records; it steers no other
        // program.
        let git = basename(segment) == "git";
        if !quiet
            && segment.environment_names.iter().any(|name| {
                !(environment::inert_environment_name(name)
                    || git && environment::git_identity_environment_name(name)
                    || name == "GH_REPO" && names_repository_to_read(segment))
            })
        {
            steered.push(index);
            if segment.executable.is_none() {
                assigned = true;
                git_blind &= segment
                    .environment_names
                    .iter()
                    .all(|name| git_ignores_shell_variable(name));
                read_blind &= segment
                    .environment_names
                    .iter()
                    .all(|name| git_read_ignores_shell_variable(name));
                github_blind &= segment
                    .environment_names
                    .iter()
                    .all(|name| github_ignores_shell_variable(name));
            }
        }
        // A trailing `2>&1` only joins stderr to the segment's own stdout. It
        // writes no file and is not an operand, so the Git and GitHub CLI
        // grammars attribute the command without it. A quoted `"2>&1"`
        // operand is not a redirect and stays in place.
        let merged = crate::pretool::without_stderr_merge(segment);
        let cli_segment = merged.as_ref().unwrap_or(segment);
        // A `-C` into the checkout an earlier `git worktree add` creates
        // cannot be route-checked before that directory exists. The
        // subcommand is the same either way, so it is attributed as the
        // unrouted form; the native proof still decides the read.
        let unrouted = git
            .then(|| crate::pretool::new_checkout_route(command, index, context))
            .flatten()
            .map(|position| {
                let mut unrouted = cli_segment.clone();
                unrouted.arguments.drain(position..position + 2);
                unrouted
            });
        let cli_segment = unrouted.as_ref().unwrap_or(cli_segment);
        let proof_context = entered.proof(index, context);
        match basename(segment).as_str() {
            "git" => {
                let routes = entered.routes(index, context);
                git::observe_routed(cli_segment, index, &mut result, &routes, proof_context)
            }
            "gh" => {
                let probe = (proof_context, deadline, environment);
                github::observe(cli_segment, index, &mut result, probe)
            }
            _ => {}
        }
        domains::observe(command, segment, index, &mut result, context);
    }
    deadline_check(deadline)?;
    result.mark_uncertain(&steered);
    result.normalize();
    Ok(result)
}

/// Whether `git ARGUMENTS` is a read that starts no hook or helper, which
/// read whatever environment names they like.
pub(crate) fn git_read_starts_no_user_program(arguments: &[String]) -> bool {
    git::starts_no_user_program(arguments)
}

/// A lowercase shell variable such as `dir` or `out_dir` is not one Git, or
/// a program Git starts, reads from its environment. Git's own settings are
/// uppercase (`GIT_DIR`, `PAGER`, `EDITOR`), and
/// [`crate::pretool::generic::chain_literals::ordinary_name`] refuses the lowercase
/// names that still steer: the proxy names curl reads (`http_proxy`) and the
/// ones a shell ties to its own state (zsh's `path`, `cdpath`).
fn git_ignores_shell_variable(name: &str) -> bool {
    name.bytes()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        && name.bytes().any(|byte| byte.is_ascii_lowercase())
        && crate::pretool::generic::chain_literals::ordinary_name(name)
}

/// [`git_ignores_shell_variable`], or a capitalised name such as `REF` that
/// [`plain_name`](crate::pretool::generic::chain_literals::inert::assigned::plain_name)
/// accepts: no Git setting, no name the shell or a pager reads, and no part
/// of a name a program reads to choose what it runs (`*_COMMAND`, `*_DIR`,
/// `*_CONFIG`). Git itself reads none of these, so it holds before a Git
/// read that starts no hook or helper.
fn git_read_ignores_shell_variable(name: &str) -> bool {
    git_ignores_shell_variable(name)
        || name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            && name.bytes().any(|byte| byte.is_ascii_alphabetic())
            && crate::pretool::generic::chain_literals::inert::assigned::plain_name(name)
}

/// Names scripts give a folder or file of their own, as in
/// `OUT_DIR=out; gh pr view 11 > "$OUT_DIR/pr.txt"`. [`git_read_ignores_shell_variable`]
/// refuses them for the part they share with `SSL_CERT_DIR` or
/// `GIT_INDEX_FILE`, so they are matched whole: the GitHub CLI and the Git it
/// starts read none of them.
const SCRIPT_PLACE_NAMES: &str = "BASE_DIR BODY_FILE BUILD_DIR DATA_DIR DIR FILE LOG_DIR \
    LOG_FILE NOTES_FILE OUT_DIR OUT_FILE OUTPUT_DIR OUTPUT_FILE REPO_DIR ROOT_DIR RUN_DIR \
    WORK_DIR";

/// Whether the GitHub CLI never reads `name`.
fn github_ignores_shell_variable(name: &str) -> bool {
    git_read_ignores_shell_variable(name)
        || SCRIPT_PLACE_NAMES
            .split_ascii_whitespace()
            .any(|place| place == name)
}

#[cfg(test)]
mod parameter_expansion_regression_tests {
    use super::{expands_nothing, plain_parameter_expansions};

    #[test]
    fn ansi_c_literal_proof_does_not_skip_parameter_expansion() {
        assert!(expands_nothing("x=$'a'"));
        assert!(plain_parameter_expansions("x=$?"));
        assert!(!plain_parameter_expansions(r#"x="$'$GIT_DIR'""#));
        assert!(plain_parameter_expansions(r#"slug="${PWD//\//_}""#));
        assert!(plain_parameter_expansions(r#"base="${name%.md}""#));
        assert!(!plain_parameter_expansions(r#"part="${name:1:2}""#));
        assert!(!plain_parameter_expansions(r#"slug="${PWD//x/$(id)}""#));
        assert!(!plain_parameter_expansions(r#"slug="${GIT_DIR//x/_}""#));
    }
}
