//! Proof for `rg` arguments: every path it may read, the ignore files that
//! could re-include hidden ones, and the options that change either.

use super::super::search_scope::rg_note_tree_proven;
use super::{
    names_only, options, rg_whitelist, short_search_option, sibling, tree, unsafe_search_value,
    ReadContext, SearchValueRole,
};

/// `literal_words` are the segment's quoted words, as
/// `listing_reads::literal_words` reads them.
pub(in crate::pretool) fn safe_rg_stdin_arguments(
    arguments: &[String],
    literal_words: &[String],
) -> bool {
    let context = crate::pretool::PathContext {
        literal_words,
        ..Default::default()
    };
    safe_rg_arguments_inner(arguments, context, true, true, true)
}

/// An `rg` segment inside its command. A missing operand is proven only
/// while it stays missing: no other segment may create a file, directory or
/// link there, because `rg` reads whatever appears at that path and walks it
/// when it turns out to be a directory.
pub(super) fn safe_rg_segment(
    model: &crate::CanonicalCommandV1,
    segment: &crate::CommandSegmentV1,
    context: ReadContext<'_>,
) -> bool {
    // Downstream of a pipe and with no path operand, `rg` reads the previous
    // step's output: it opens no file and walks no directory, so the ignore
    // files below the working directory have nothing to re-include and the
    // root proof has no root to answer for. Without this, every
    // `git diff | rg PATTERN` in a repository whose `.gitignore` carries a
    // `!.env.example` rule went to review for a search that never touches
    // the tree.
    let words = crate::pretool::listing_reads::literal_words(&segment.text);
    let context = ReadContext {
        literal_words: &words,
        ..context
    };
    if segment.pipeline_index > 0
        && config_cannot_add_arguments(&segment.arguments, context)
        && safe_rg_stdin_arguments(&segment.arguments, &words)
    {
        return true;
    }
    // The absent-root proof reads a root as the command spells it. Windows
    // drops the backslashes of an unquoted `C:\work\missing` before `rg`
    // runs, so the search would open the drive-relative `C:workmissing` the
    // proof never measured; the drive screen keeps the proof to spellings
    // that reach the program intact.
    let absent = crate::pretool::directory_targets::drive_targets_quoted(segment)
        && model
            .segments
            .iter()
            .filter(|other| other.span != segment.span)
            .all(super::grep::creates_nothing);
    safe_rg_arguments_inner(&segment.arguments, context, false, true, absent)
        || super::rg_widened::widened_names_listing(&segment.arguments, context, |kept| {
            safe_rg_arguments_inner(kept, context, false, true, absent)
        })
}

/// A review reason for a lone `rg` held back only because an ignore file
/// under its roots re-includes a hidden file it would then read. Told just
/// that the command "could not be confirmed read-only", agents split it
/// further; naming the directories to search is what Guard can prove.
/// `None` for every other command.
pub(in crate::pretool) fn rg_hidden_whitelist_reason(
    model: &crate::CanonicalCommandV1,
    context: ReadContext<'_>,
) -> Option<String> {
    let [segment] = model.segments.as_slice() else {
        return None;
    };
    let held = model.confidence == "exact"
        && !model.path_overridden
        && model.wrapper_chain.is_empty()
        && segment.environment_names.is_empty()
        && super::super::executable_basename(segment.executable.as_deref()?) == "rg"
        && safe_rg_arguments_inner(&segment.arguments, context, false, false, true)
        && !safe_rg_arguments_inner(&segment.arguments, context, false, true, true);
    held.then(|| {
        "HOL Guard requires review because an ignore file here re-includes a hidden file (for example a `!.env.example` rule), so rg would read that file too. Name the directories to search, such as `rg PATTERN src docs`, or list names with `rg --files`."
            .to_owned()
    })
}

/// Whether no inherited `RIPGREP_CONFIG_PATH` can add arguments to this
/// `rg`.
///
/// A config file's lines become command-line arguments, so one can hand the
/// command a path of its own. A filter that only reads its input would then
/// search that file instead, which is why a piped `rg` still has to answer
/// for the config even though it walks no tree itself.
fn config_cannot_add_arguments(arguments: &[String], context: ReadContext<'_>) -> bool {
    context.ripgrep_config_absent || config_option_present(arguments)
}

/// Short options that take the next argument as their value, as the parsed
/// pass below reads them.
pub(super) const RG_SHORT_VALUE_OPTIONS: [char; 13] = [
    'e', 'f', 'g', 'A', 'B', 'C', 'E', 'j', 'm', 'M', 'r', 't', 'T',
];

/// `grep`'s file filters. `rg` has no flag of these names (its own are
/// `--glob` and `--iglob`), so it rejects the command line before reading.
const GREP_ONLY_FILTER_FLAGS: [&str; 4] =
    ["--include", "--exclude", "--exclude-dir", "--include-dir"];

/// Whether `--no-config` is here as an option rather than as the value of
/// one.
///
/// `rg -e --no-config` searches its input for that string, and
/// `rg --replace --no-config` writes it over every match: an option takes
/// the next argument whatever it looks like. Reading either as the flag
/// would clear a config the command still loads, and the config's lines
/// become arguments of their own, so option values are stepped over here the
/// way the parsed pass steps over them, and `--` ends the options.
fn config_option_present(arguments: &[String]) -> bool {
    let mut pending_value = false;
    for argument in arguments {
        if std::mem::take(&mut pending_value) {
            continue;
        }
        if argument == "--" {
            return false;
        }
        if let Some(name) = argument.strip_prefix("--").filter(|name| !name.is_empty()) {
            match name.split_once('=') {
                // `--opt=value` carries its value, so the next argument is an
                // option or an operand again.
                Some((name, _)) => {
                    if name == "no-config" {
                        return true;
                    }
                }
                None => {
                    if name == "no-config" {
                        return true;
                    }
                    pending_value = options::rg_value_role(argument).is_some();
                }
            }
            continue;
        }
        if let Some(cluster) = argument.strip_prefix('-').filter(|rest| !rest.is_empty()) {
            // The first value-taking letter consumes the rest of the cluster,
            // and the next argument only when nothing is attached to it.
            if let Some((offset, option)) = cluster
                .char_indices()
                .find(|(_, option)| RG_SHORT_VALUE_OPTIONS.contains(option))
            {
                pending_value = cluster[offset + option.len_utf8()..].is_empty();
            }
        }
    }
    false
}

/// `rg` over files that exist, none of them missing.
pub(super) fn safe_named_files(arguments: &[String], context: ReadContext<'_>) -> bool {
    safe_rg_arguments_inner(arguments, context, false, true, false)
}

fn safe_rg_arguments_inner(
    arguments: &[String],
    context: ReadContext<'_>,
    stdin_only: bool,
    prove_roots: bool,
    allow_absent: bool,
) -> bool {
    rg_arguments_pass(
        arguments,
        context,
        stdin_only,
        prove_roots,
        false,
        allow_absent,
    )
}

/// One pass over `rg` arguments. With `pattern_from_option`, every
/// positional is a path, as it is when `-e` or `-f` appears anywhere.
fn rg_arguments_pass(
    arguments: &[String],
    context: ReadContext<'_>,
    stdin_only: bool,
    prove_roots: bool,
    pattern_from_option: bool,
    allow_absent: bool,
) -> bool {
    let mut pending_value: Option<SearchValueRole> = None;
    // `-g`/`--glob` (not the case-blind `--iglob`) awaiting its value.
    let mut pending_glob = false;
    // Inclusion globs the name screen cannot clear, such as `*.md`; proven
    // below by what they select on disk.
    let mut unscreened_globs: Vec<&str> = Vec::new();
    let mut pattern_supplied = pattern_from_option;
    let mut pattern_option_seen = false;
    let mut options_enabled = true;
    let mut paths_only = false;
    // A content search rooted only at a parent outside the repository.
    let mut parent_content_root = false;
    let mut config_disabled = false;
    let mut roots: Vec<&str> = Vec::new();
    let mut unproven_roots: Vec<&str> = Vec::new();
    // Every `-g`/`--glob` value, and whether any glob was spelled in a form
    // this pass does not read one by one (`--iglob`, a short cluster).
    let mut globs: Vec<&str> = Vec::new();
    let mut globs_unread = false;
    for argument in arguments {
        if let Some(role) = pending_value.take() {
            if matches!(role, SearchValueRole::RgGlob) {
                if pending_glob {
                    globs.push(argument);
                } else {
                    globs_unread = true;
                }
            }
            if unsafe_search_value(role, argument, context) {
                if !std::mem::take(&mut pending_glob) || stdin_only {
                    return false;
                }
                unscreened_globs.push(argument);
                continue;
            }
            pending_glob = false;
            // `--file` is the only path-valued option and supplies patterns.
            if matches!(role, SearchValueRole::Pattern | SearchValueRole::Path) {
                pattern_supplied = true;
                pattern_option_seen = true;
            }
            continue;
        }
        if options_enabled && argument == "--" {
            options_enabled = false;
            continue;
        }
        if options_enabled && argument.starts_with("--") {
            let (name, attached) = argument.split_once('=').unwrap_or((argument.as_str(), ""));
            // rg reads `--glob=` as an empty value, so the next word stays an
            // operand and must not be read as the value (an exclusion). A
            // nonempty value may itself end in `=`, as in `--regexp=a=`.
            if (argument.contains('=') && attached.is_empty())
                || matches!(
                    name,
                    "--hidden"
                        | "--unrestricted"
                        | "--no-ignore"
                        | "--no-ignore-vcs"
                        | "--no-ignore-global"
                        | "--no-ignore-parent"
                        | "--no-ignore-dot"
                        | "--no-ignore-exclude"
                        | "--no-ignore-files"
                        | "--follow"
                        | "--pre"
                        | "--pre-glob"
                        | "--hostname-bin"
                )
            {
                return false;
            }
            // grep's file filters are not rg flags. rg stops at an
            // unrecognized flag before it opens anything, so the spelling
            // reads nothing; the operands are still proven below.
            if GREP_ONLY_FILTER_FLAGS.contains(&name) {
                continue;
            }
            let role = options::rg_value_role(name);
            config_disabled |= name == "--no-config";
            if name == "--files" {
                // A later `--json` turns the listing back into a search.
                if stdin_only || arguments.iter().any(|word| word == "--json") {
                    return false;
                }
                paths_only = true;
            }
            if role.is_none() && !options::safe_rg_flag(name) {
                return false;
            }
            if let Some(role) = role {
                if stdin_only && matches!(role, SearchValueRole::Path) {
                    return false;
                }
                let glob = name == "--glob";
                if matches!(role, SearchValueRole::RgGlob) && !attached.is_empty() {
                    if glob {
                        globs.push(attached);
                    } else {
                        globs_unread = true;
                    }
                }
                if attached.is_empty() {
                    pending_value = Some(role);
                    pending_glob = glob;
                } else if unsafe_search_value(role, attached, context) {
                    if !glob || stdin_only {
                        return false;
                    }
                    unscreened_globs.push(attached);
                } else if matches!(role, SearchValueRole::Pattern | SearchValueRole::Path) {
                    pattern_supplied = true;
                    pattern_option_seen = true;
                }
            }
            continue;
        }
        if options_enabled && argument.starts_with('-') && argument.len() > 1 {
            if stdin_only
                && argument[1..]
                    .chars()
                    .take_while(|option| {
                        !matches!(
                            option,
                            'e' | 'g' | 'A' | 'B' | 'C' | 'E' | 'j' | 'm' | 'M' | 'r' | 't' | 'T'
                        )
                    })
                    .any(|option| option == 'f')
            {
                return false;
            }
            if let Some(glob) = argument.strip_prefix("-g").filter(|glob| !glob.is_empty()) {
                globs.push(glob);
                if unsafe_search_value(SearchValueRole::RgGlob, glob, context) {
                    if stdin_only {
                        return false;
                    }
                    unscreened_globs.push(glob);
                }
                continue;
            }
            globs_unread |= argument != "-g" && argument[1..].contains('g');
            let parsed = short_search_option(
                argument,
                &['u', '.', 'L'],
                &[
                    ('e', SearchValueRole::Pattern),
                    ('f', SearchValueRole::Path),
                    ('g', SearchValueRole::RgGlob),
                    ('A', SearchValueRole::Other),
                    ('B', SearchValueRole::Other),
                    ('C', SearchValueRole::Other),
                    ('E', SearchValueRole::Other),
                    ('j', SearchValueRole::Other),
                    ('m', SearchValueRole::Other),
                    ('M', SearchValueRole::Other),
                    ('r', SearchValueRole::Other),
                    ('t', SearchValueRole::RgType),
                    ('T', SearchValueRole::Other),
                ],
                context,
            );
            let Ok((next_value, supplied_pattern)) = parsed else {
                return false;
            };
            pending_glob = matches!(next_value, Some(SearchValueRole::RgGlob));
            pending_value = next_value;
            pattern_supplied |= supplied_pattern;
            pattern_option_seen |= supplied_pattern;
            continue;
        }
        if paths_only || pattern_supplied {
            if stdin_only {
                return false;
            }
            // A broad search of only parent directories traverses unrelated
            // sibling projects. Named sibling paths still use canonical
            // provenance checks; `rg pattern ../` reviews above the repo root.
            // A `--files` listing reads no contents, so `..` there owes only
            // the names-only proof an absolute parent path owes. `--files`
            // may follow the operand, so the refusal waits for the end.
            let directories: Vec<_> = argument
                .split('/')
                .filter(|part| !part.is_empty() && *part != ".")
                .collect();
            let only_parents = !directories.is_empty() && directories.iter().all(|p| *p == "..");
            parent_content_root |=
                only_parents && !tree::parent_root_inside_repository(argument, context);
            roots.push(argument);
            // A shell glob that lexically could reach a hidden or credential
            // path is still proven when every expansion is an ordinary file,
            // or a directory below the cwd whose whole tree is ordinary.
            //
            // A root no reading proof admits is kept for the end of the
            // pass rather than refused here: `--files` may be spelled after
            // its operands, and what it leaves is a listing, which owes the
            // proof a listing owes.
            //
            // A root that is not there walks nothing: `rg` prints its own
            // "No such file or directory" and exits, the way `ls` of the
            // same path does. Agents pass a fixed list of roots
            // (`rg PATTERN src tests docs`) whether or not each one exists,
            // and probe for an optional directory the same way. The
            // listing proof screens the nearest existing ancestor and every
            // missing name, and `allow_absent` keeps it to commands whose
            // other steps cannot put a file, directory or link there first.
            // Screened once every glob is known, below.
        } else {
            // The first positional is the pattern, screened the way a `-e`
            // pattern is: a word the shell can still expand into a credential
            // operand is not matching text yet.
            if unsafe_search_value(SearchValueRole::Pattern, argument, context) {
                return false;
            }
            pattern_supplied = true;
        }
    }
    if parent_content_root && !paths_only {
        return false;
    }
    // `rg` takes the first positional as the pattern only when no `-e` or
    // `-f` supplies one, wherever that option appears: in `rg .env -e KEY`,
    // `.env` is a path. `--files` takes no pattern at all, so under it every
    // positional is a path too, wherever the flag is spelled: in
    // `rg ~/.ssh --files` the operand is the directory listed, and reading it
    // as a pattern left the root unproven. Check again with every positional
    // as a path.
    if (pattern_option_seen || paths_only) && !pattern_from_option {
        return rg_arguments_pass(
            arguments,
            context,
            stdin_only,
            prove_roots,
            true,
            allow_absent,
        );
    }
    // A glob may follow the roots it narrows, so roots are screened only now.
    let excluded = if globs_unread {
        Vec::new()
    } else {
        super::rg_exclusions::excluded_names(&globs)
    };
    let mut unmatched_globs: Vec<&str> = Vec::new();
    for &argument in &roots {
        if unsafe_search_value(SearchValueRole::Path, argument, context)
            && !tree::rg_root_inside_cwd(argument, context)
            && !sibling::rg_sibling_repository_root(argument, context, &excluded)
            && !sibling::named_path(argument, context, allow_absent)
            && !proven_absent_root(argument, context, allow_absent)
            && !tree::safe_recursive_search_target(argument, context)
            && !tree::safe_literal_bracket_search_target(argument, context)
            && !rg_note_tree_proven(argument, &narrowing_globs(arguments), context)
            && (!argument.contains(['*', '?', '['])
                || tree::glob_may_name_an_option(argument, context)
                || !tree::safe_glob_search_operand(argument, context))
        {
            // A glob that could name a credential file keeps its review.
            if allow_absent
                && !guard_secure_fs::credential_named_path(std::path::Path::new(argument))
                && super::grep::unmatched_glob(argument, context)
            {
                unmatched_globs.push(argument);
            } else {
                unproven_roots.push(argument);
            }
        }
    }
    // A glob that matches nothing reaches `rg` as the literal word under
    // bash, which names no file, and fails the command under zsh's
    // `nomatch`: `rg -ln KEY handlers_*.rs` after a `cd` that may not have
    // happened reads nothing, and no ignore file can re-include anything
    // below it. The roots `rg` walks are the rest. Under `nullglob` the
    // word disappears instead, and once every root is gone `rg` walks the
    // working directory, which an empty list of walked roots proves.
    let walked_roots: Vec<&str> = roots
        .iter()
        .copied()
        .filter(|root| !unmatched_globs.contains(root))
        .collect();
    // An inherited RIPGREP_CONFIG_PATH prepends its lines to these
    // arguments, so `--pre`, `--hidden` or `--no-ignore` there would undo
    // every check above. A stdin filter walks no files, so the config's
    // file options have nothing to act on.
    // A root that only climbs is read as the directory it climbs to, the way
    // the names-only proof reads it.
    let folded_roots: Vec<String> = walked_roots
        .iter()
        .map(|root| {
            names_only::folded_climb(root, context)
                .and_then(|path| path.to_str().map(str::to_owned))
                .unwrap_or_else(|| (*root).to_owned())
        })
        .collect();
    let folded_roots: Vec<&str> = folded_roots.iter().map(String::as_str).collect();
    let scope: &[&str] = if walked_roots.is_empty() {
        &["."]
    } else {
        &folded_roots
    };
    // An option that takes a value and gets none (`rg PATTERN src -r`) is a
    // usage error: rg exits before it opens anything. That holds only for the
    // options whose value never names a pattern, path or glob.
    pending_value.is_none_or(|role| matches!(role, SearchValueRole::Other))
        && (unproven_roots.is_empty()
            || (paths_only
                && unproven_roots
                    .iter()
                    .all(|root| names_only::safe_names_only_search_target(root, context))
                && names_only_globs_proven(arguments, &unproven_roots, context)))
        && (!stdin_only || pattern_supplied)
        && (stdin_only || config_disabled || context.ripgrep_config_absent)
        && (stdin_only
            || paths_only
            || !prove_roots
            || rg_whitelist::roots_proven(&walked_roots, &narrowing_globs(arguments), context))
        && (unscreened_globs.is_empty()
            || super::super::search_scope::rg_glob_scope_proven(
                scope,
                &unscreened_globs,
                context.home_dir,
                context.cwd,
                paths_only && super::rg_widened::screens_every_glob(arguments, &unscreened_globs),
            ))
}

/// Whether the inclusion globs of a names-only listing select nothing its
/// walk skipped.
///
/// A `-g` match outranks `rg`'s hidden filter, so `-g .ssh` enters a hidden
/// directory the names-only walk stepped over. A literal glob can pass the
/// name screen and so never reach the glob-scope proof on its own; under a
/// names-only root every inclusion glob is proven by what it selects.
///
/// The scope proof reads a relative root against the working directory, so
/// each root is expanded first as the names-only walk expanded it: `~/scratch`
/// is the home directory's `scratch`, not a `~` folder below the cwd.
fn names_only_globs_proven(arguments: &[String], roots: &[&str], context: ReadContext<'_>) -> bool {
    let globs = inclusion_globs(arguments);
    if globs.is_empty() {
        return true;
    }
    let Some(expanded) = roots
        .iter()
        .map(|root| {
            names_only::folded_climb(root, context)
                .or_else(|| tree::expanded_operand(root, context))
                .and_then(|path| path.to_str().map(str::to_owned))
        })
        .collect::<Option<Vec<String>>>()
    else {
        return false;
    };
    let expanded: Vec<&str> = expanded.iter().map(String::as_str).collect();
    super::super::search_scope::rg_glob_scope_proven(
        &expanded,
        &globs,
        context.home_dir,
        context.cwd,
        super::rg_widened::names_only_listing(arguments),
    )
}

/// A root that is not there, where no other step of the command could put
/// one there first. The filesystem screen runs only when `allow_absent`
/// holds, so a command that creates the root pays nothing for the check.
fn proven_absent_root(value: &str, context: ReadContext<'_>, allow_absent: bool) -> bool {
    allow_absent && super::grep::absent_target(value, context)
}

/// The inclusions that may narrow which re-included entries a search can
/// reach, empty when they cannot be read that way.
///
/// `--iglob` folds case and the scope filter's matcher does not, so a search
/// carrying one narrows nothing. Exclusions only take files away, so leaving
/// them out keeps the modeled selection at least as wide as ripgrep's.
fn narrowing_globs(arguments: &[String]) -> Vec<&str> {
    // Parse option values using the same rules as the inclusions. A bare
    // `--` may itself be the value of `--context-separator` rather than
    // ending the option list; an `--iglob` after it is still case-blind.
    let (globs, case_blind) = parsed_inclusion_globs(arguments);
    if case_blind {
        Vec::new()
    } else {
        globs
    }
}

/// Every `-g`, `--glob` or `--iglob` value that selects rather than excludes.
pub(super) fn inclusion_globs(arguments: &[String]) -> Vec<&str> {
    parsed_inclusion_globs(arguments).0
}

/// Share the option/value scan between the inclusion list and the
/// case-blind guard. A short cluster ends at its first value-taking option;
/// long options consume a separate value when no `=` value was attached.
fn parsed_inclusion_globs(arguments: &[String]) -> (Vec<&str>, bool) {
    let mut globs = Vec::new();
    let mut case_blind = false;
    let mut arguments = arguments.iter();
    while let Some(argument) = arguments.next() {
        if argument == "--" {
            break;
        }
        let value = if let Some(long) = argument.strip_prefix("--") {
            match long.split_once('=') {
                Some(("glob", value)) => Some(value),
                Some(("iglob", value)) => {
                    case_blind = true;
                    Some(value)
                }
                Some(_) => None,
                None if long == "glob" => arguments.next().map(String::as_str),
                None if long == "iglob" => {
                    case_blind = true;
                    arguments.next().map(String::as_str)
                }
                None if options::rg_value_role(argument).is_some() => {
                    arguments.next();
                    None
                }
                None => None,
            }
        } else if let Some(cluster) = argument.strip_prefix('-') {
            match cluster
                .char_indices()
                .find(|(_, option)| "efgABCEjmMrtT".contains(*option))
            {
                Some((at, option)) => {
                    let attached = &cluster[at + option.len_utf8()..];
                    let value = if attached.is_empty() {
                        arguments.next().map(String::as_str)
                    } else {
                        Some(attached)
                    };
                    value.filter(|_| option == 'g')
                }
                None => None,
            }
        } else {
            None
        };
        if let Some(value) = value.filter(|value| !value.starts_with('!')) {
            globs.push(value);
        }
    }
    (globs, case_blind)
}

#[cfg(test)]
mod tests {
    use super::{config_option_present, safe_rg_segment, safe_rg_stdin_arguments};

    fn arguments(line: &str) -> Vec<String> {
        line.split_whitespace().map(str::to_owned).collect()
    }

    /// A root with nothing at it opens no file and walks no directory, so
    /// `rg` reads it the way `grep -r` and `ls` already read the same path.
    /// The screens stay: a missing name inside a credential location is
    /// still refused, and a step that could create the root first takes the
    /// proof away.
    #[test]
    fn a_missing_root_is_proven_unless_a_step_could_create_it() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/rg-absent-roots")
            .join(std::process::id().to_string());
        let home = root.join("home");
        let repo = home.join("work/app");
        std::fs::create_dir_all(repo.join("src")).unwrap();
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        std::fs::write(repo.join("src/index.ts"), "export const x = 1;\n").unwrap();
        let (home, repo) = (
            crate::runtime_read_paths::canonicalize_text(&home).unwrap(),
            crate::runtime_read_paths::canonicalize_text(&repo).unwrap(),
        );
        let context = crate::pretool::PathContext {
            home_dir: home.to_str(),
            cwd: repo.to_str(),
            ripgrep_config_absent: true,
            gem_config_absent: true,
            http_config_absent: false,
            openssl_config_absent: false,
            ffreport_absent: false,
            ..Default::default()
        };
        let r = crate::test_shell_paths::shell_word(&repo);
        let h = crate::test_shell_paths::shell_word(&home);
        for (command, allowed) in [
            (format!("rg -ln x {r}/src"), true),
            // The operand is not there: the search prints an error and
            // exits, alone as much as beside a real root.
            (format!("rg -ln x {r}/missing"), true),
            (format!("rg -ln x {r}/src {r}/missing"), true),
            (format!("rg --files {r}/missing"), true),
            (format!("rg -ln x {r}/missing || echo none"), true),
            (format!("rg -ln x {r}/missing | head -5"), true),
            // A missing name may not spell a credential location, and the
            // ancestor it hangs from must be one a listing could name.
            (format!("rg -ln x {h}/.ssh/missing"), false),
            (format!("rg -ln x {r}/missing/id_rsa"), false),
            (format!("rg -ln x {r}/missing/.env"), false),
            // A peer step that could put a file, directory or link at the
            // root takes the proof away: `rg` walks whatever appears there.
            (
                format!("mkdir -p {r}/missing && rg -ln x {r}/missing"),
                false,
            ),
            (format!("touch {r}/missing && rg -n x {r}/missing"), false),
            (
                format!("ln -s {r}/src {r}/missing && rg -ln x {r}/missing"),
                false,
            ),
            (format!("rg -ln x {r}/missing; mkdir -p {r}/missing"), false),
        ] {
            let model = crate::parse_command(&crate::CommandModelRequestV1 {
                command: command.clone(),
                dialect: "posix".to_owned(),
                transport: "shell_string".to_owned(),
                extraction_provenance: "guard-shell".to_owned(),
            })
            .unwrap();
            let Some(segment) = model
                .segments
                .iter()
                .find(|segment| segment.executable.as_deref() == Some("rg"))
            else {
                assert!(!allowed, "{command}");
                continue;
            };
            assert_eq!(
                safe_rg_segment(&model, segment, context),
                allowed,
                "{command}"
            );
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    /// The shell expands `~` from its own `HOME`, while the absent-root proof
    /// reads the declared one. When the two name different directories the
    /// search can walk a tree that is there under the shell's home although
    /// the proof measured a name that is not there under the declared one, so
    /// a `~` root keeps its review until `shell_home_matches` holds.
    #[test]
    fn a_tilde_root_is_proven_absent_only_once_the_shell_home_matches() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/rg-absent-tilde-roots")
            .join(std::process::id().to_string());
        let declared = root.join("declared");
        let shell = root.join("shell");
        std::fs::create_dir_all(declared.join("work/app/src")).unwrap();
        // The same spelling names a real tree under the shell's home.
        std::fs::create_dir_all(shell.join("work/notes")).unwrap();
        std::fs::write(shell.join("work/notes/todo.md"), "fixture\n").unwrap();
        let declared = crate::runtime_read_paths::canonicalize_text(&declared).unwrap();
        let cwd = declared.join("work/app");
        for (shell_home_matches, allowed) in [(false, false), (true, true)] {
            let context = crate::pretool::PathContext {
                home_dir: declared.to_str(),
                cwd: cwd.to_str(),
                ripgrep_config_absent: true,
                gem_config_absent: true,
                http_config_absent: false,
                openssl_config_absent: false,
                ffreport_absent: false,
                shell_home_matches,
                ..Default::default()
            };
            let command = "rg -ln fixture ~/work/notes".to_owned();
            let model = crate::parse_command(&crate::CommandModelRequestV1 {
                command: command.clone(),
                dialect: "posix".to_owned(),
                transport: "shell_string".to_owned(),
                extraction_provenance: "guard-shell".to_owned(),
            })
            .unwrap();
            let segment = model
                .segments
                .iter()
                .find(|segment| segment.executable.as_deref() == Some("rg"))
                .unwrap();
            assert_eq!(
                safe_rg_segment(&model, segment, context),
                allowed,
                "{command} with shell_home_matches={shell_home_matches}"
            );
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    /// Windows drops the backslashes of an unquoted drive path before the
    /// program runs, so `rg PATTERN C:\work\notes` opens the drive-relative
    /// `C:worknotes` while the absent-root proof measured the spelling as
    /// written. The proof waits for a spelling that reaches `rg` intact.
    #[cfg(windows)]
    #[test]
    fn an_unquoted_drive_root_is_never_proven_absent() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/rg-absent-drive-roots")
            .join(std::process::id().to_string());
        std::fs::create_dir_all(root.join("work/app/src")).unwrap();
        let root = crate::runtime_read_paths::canonicalize_text(&root).unwrap();
        let cwd = root.join("work/app");
        // The same missing root, spelled with the separators Windows uses.
        let missing = root.join("work").join("notes").display().to_string();
        let context = crate::pretool::PathContext {
            home_dir: root.to_str(),
            cwd: cwd.to_str(),
            ripgrep_config_absent: true,
            gem_config_absent: true,
            http_config_absent: false,
            openssl_config_absent: false,
            ffreport_absent: false,
            shell_home_matches: true,
            ..Default::default()
        };
        for (quoted, allowed) in [(false, false), (true, true)] {
            let command = if quoted {
                format!("rg -ln fixture \"{missing}\"")
            } else {
                format!("rg -ln fixture {missing}")
            };
            let model = crate::parse_command(&crate::CommandModelRequestV1 {
                command: command.clone(),
                dialect: "posix".to_owned(),
                transport: "shell_string".to_owned(),
                extraction_provenance: "guard-shell".to_owned(),
            })
            .unwrap();
            let segment = model
                .segments
                .iter()
                .find(|segment| segment.executable.as_deref() == Some("rg"))
                .unwrap();
            assert_eq!(
                safe_rg_segment(&model, segment, context),
                allowed,
                "{command}"
            );
        }
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn the_flag_counts_only_where_ripgrep_reads_it_as_an_option() {
        for line in [
            "--no-config PATTERN",
            "-n --no-config PATTERN",
            "--no-config -e PATTERN",
            "-e PATTERN --no-config",
            "-A3 --no-config PATTERN",
            "--max-count=2 --no-config PATTERN",
            "-in --no-config PATTERN",
        ] {
            assert!(config_option_present(&arguments(line)), "{line}");
        }
        for line in [
            "PATTERN",
            // The value of an option, whatever it is spelled like.
            "-e --no-config",
            "--max-count --no-config",
            "--replace --no-config",
            "-f --no-config",
            "-C --no-config -e PATTERN",
            "-ie --no-config",
            // Past `--` every argument is an operand.
            "-- --no-config",
            "PATTERN -- --no-config",
        ] {
            assert!(!config_option_present(&arguments(line)), "{line}");
        }
    }

    #[test]
    fn case_blind_globs_after_consumed_option_values_cannot_narrow() {
        use super::{inclusion_globs, narrowing_globs};
        let args = arguments("KEY --context-separator -- --iglob *.TS -g src/**");
        assert_eq!(inclusion_globs(&args), vec!["*.TS", "src/**"]);
        assert!(narrowing_globs(&args).is_empty());

        for line in ["KEY --iglob=*.TS -g src/**", "KEY --iglob *.TS -g src/**"] {
            assert!(narrowing_globs(&arguments(line)).is_empty(), "{line}");
        }

        // An option's operand, or a positional operand after the real
        // delimiter, is not an actual case-insensitive glob.
        assert_eq!(
            narrowing_globs(&arguments("KEY -e --iglob -g src/**")),
            vec!["src/**"]
        );
        assert!(inclusion_globs(&arguments("KEY -- --iglob *.TS -g src/**")).is_empty());
    }

    /// The pattern a piped `rg` matches is text, but the shell expands the
    /// word first: `.env{,.local}` leaves a second operand `rg` would open,
    /// so the stdin proof refuses it while an ordinary pattern keeps it.
    #[test]
    fn an_expandable_pattern_is_not_proven_stdin_text() {
        for line in [
            "-v .env",
            "--invert-match secret",
            "^handler",
            // A regex joins two words with `.*`, and its text names no
            // file: only a credential marker standing in the word itself
            // makes the shell able to reach one.
            "cookie.*name",
            "a.*b",
            "auth_token.*=",
            "Delegate.*=>",
            "Auth.*Provider",
            "token.*expired",
            "-e auth.*header",
        ] {
            assert!(safe_rg_stdin_arguments(&arguments(line), &[]), "{line}");
        }
        for line in [".env{,.local}", "-e .env{,.local}", ".env*", ".ssh/*"] {
            assert!(!safe_rg_stdin_arguments(&arguments(line), &[]), "{line}");
        }
    }
}
