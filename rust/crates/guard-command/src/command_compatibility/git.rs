use super::{git_entered::Routes, CommandSegmentV1, CompatibilityObservations};

#[path = "git_allow_scope.rs"]
mod git_allow_scope;
#[path = "git_fetch.rs"]
mod git_fetch;
#[path = "git_hooks_path.rs"]
mod git_hooks_path;
#[path = "git_inline_config.rs"]
mod git_inline_config;
pub(crate) use git_allow_scope::{
    checkout_index_writes_work_tree_only, repository_routes_verified, runs_configured_program,
    subcommand_settles_uncertainty,
};
pub(crate) use git_hooks_path::rooted_hooks_inert;
use git_inline_config::inline_setting_is_inert;

const RULES: &[(&str, &str)] = &[
    ("branch", "command.git.branch"),
    ("worktree", "command.git.worktree"),
    ("bisect", "command.git.bisect"),
    ("notes", "command.git.notes"),
    ("replace", "command.git.replace"),
    ("maintenance", "command.git.maintenance"),
    ("pull", "command.git.pull"),
    ("push", "command.git.push"),
    ("clone", "command.git.clone"),
    ("fetch", "command.git.fetch"),
    ("remote", "command.git.remote"),
    ("status", "command.git.status"),
    ("log", "command.git.log"),
    ("diff", "command.git.diff"),
    ("show", "command.git.show"),
    ("blame", "command.git.blame"),
    ("grep", "command.git.grep"),
    ("describe", "command.git.describe"),
    ("ls-files", "command.git.ls-files"),
    ("reflog", "command.git.reflog"),
];

/// The name Git itself resolves this subcommand to. `git-stage(1)` is
/// documented as a synonym of `git-add(1)`: the same builtin, the same
/// options, the same effect on the index. Every proof below reads the
/// subcommand word, so without this a user's Git Allow covered `git add -A`
/// and still asked about `git stage -A`.
pub(crate) fn canonical_subcommand(word: &str) -> &str {
    if word == "stage" {
        "add"
    } else {
        word
    }
}

/// Subcommands that only read the repository: Git runs no hook, credential
/// helper or transport for them. A pager or an external diff tool is chosen
/// by Git's own settings and `GIT_*` names, which assignments ahead of the
/// read never count as plain.
///
/// `status`, `diff` and `describe --dirty` are left out: they refresh the
/// index and may write it back, which runs the `post-index-change` hook, and
/// they can start `core.fsmonitor` and clean filters on changed files.
const USER_PROGRAM_FREE_READS: &[&str] = &[
    "blame",
    "cat-file",
    "for-each-ref",
    "grep",
    "log",
    "ls-files",
    "ls-tree",
    "merge-base",
    "name-rev",
    "rev-list",
    "rev-parse",
    "shortlog",
    "show",
    "show-ref",
];

/// Whether `git ARGUMENTS` is a read that starts no hook or helper, which
/// read whatever environment names they like. `branch --show-current` only
/// prints the name HEAD points at; any other `branch` form can move a ref,
/// which the reference-transaction hook sees.
pub(super) fn starts_no_user_program(arguments: &[String]) -> bool {
    let Some(index) = command_index(arguments) else {
        return false;
    };
    let Some(word) = arguments.get(index).map(|word| canonical_subcommand(word)) else {
        return false;
    };
    USER_PROGRAM_FREE_READS.contains(&word)
        || (word == "branch"
            && arguments
                .get(index + 1..)
                .is_some_and(|rest| rest == ["--show-current"]))
}

/// Reads that refresh the index before they answer, and so may start the
/// `post-index-change` hook, `core.fsmonitor` or a clean filter.
const INDEX_REFRESHING_READS: &[&str] = &["describe", "diff", "status"];

/// Whether `git ARGUMENTS` is a read whose only programs are the ones the
/// repository itself is set up to start for it. They inherit an exported
/// name, so this holds only for a value that steers no program.
pub(super) fn starts_only_repository_programs(arguments: &[String]) -> bool {
    command_index(arguments)
        .and_then(|index| arguments.get(index))
        .is_some_and(|word| INDEX_REFRESHING_READS.contains(&canonical_subcommand(word)))
}

/// Whether `git ARGUMENTS` prints the object a `REVISION:PATH` word names.
/// Elsewhere the same spelling is a refspec that moves or deletes a branch.
pub(super) fn prints_a_named_object(arguments: &[String]) -> bool {
    command_index(arguments)
        .and_then(|index| arguments.get(index))
        .is_some_and(|word| ["cat-file", "diff", "show"].contains(&canonical_subcommand(word)))
}

pub(crate) fn command_index(arguments: &[String]) -> Option<usize> {
    let mut index = 0;
    while let Some(argument) = arguments.get(index) {
        let option = argument.split('=').next().unwrap_or(argument);
        if matches!(
            option,
            "-c" | "-C"
                | "--config-env"
                | "--exec-path"
                | "--git-dir"
                | "--namespace"
                | "--super-prefix"
                | "--work-tree"
        ) {
            index += if argument.contains('=') { 1 } else { 2 };
        } else if ((argument.starts_with("-c") || argument.starts_with("-C")) && argument.len() > 2)
            || matches!(
                argument.as_str(),
                "-P" | "--no-pager"
                    | "--paginate"
                    | "--bare"
                    | "--no-replace-objects"
                    | "--literal-pathspecs"
                    | "--glob-pathspecs"
                    | "--noglob-pathspecs"
                    | "--icase-pathspecs"
                    | "--no-optional-locks"
            )
        {
            index += 1;
        } else if argument.starts_with('-') {
            return None;
        } else {
            return Some(index);
        }
    }
    None
}

fn bounded_inspection(arguments: &[String]) -> bool {
    if arguments == ["rev-parse", "--show-toplevel"] {
        return true;
    }
    let Some((command, rest)) = arguments.split_first() else {
        return false;
    };
    // These fixed built-ins cannot be replaced by aliases. The check grammar
    // proves the invocation writes nothing, whichever of its options the
    // caller spelled. This admits their capability attribution only; patch
    // read and workspace proofs remain the responsibility of the ordinary
    // command decision, not this classifier.
    (command == "apply" && crate::pretool::git_apply_check::is_check_only(rest))
        // A printing three-way merge writes none of the files it reads.
        || (command == "merge-file" && crate::pretool::git_merge_file_read::is_read_only(rest))
        // A merge-tree conflict check moves no ref, index or working file.
        || (command == "merge-tree" && crate::pretool::git_merge_tree_read::read_form(rest))
        // A stash listing and a `show` of one entry print; every other
        // stash spelling moves work and keeps its workspace attribution.
        || (command == "stash" && crate::pretool::git_stash_reads::read_form(rest))
        // A submodule status prints the recorded commit of each submodule the
        // superproject's index names; the recursive walk and every other
        // submodule spelling move work and keep their attribution.
        || (command == "submodule" && crate::pretool::git_submodule_reads::read_form(rest))
        // A bisect session's log, a note's listing and a replacement listing
        // print; every other spelling of the three moves a ref, writes the
        // notes or replacement ref, or runs a program the text names, and
        // keeps its attribution.
        || (matches!(command.as_str(), "bisect" | "notes" | "replace")
            && crate::pretool::git_side_record_reads::read_form(command, rest))
}

/// An option of a staged-index diff that only shapes what the command prints.
fn bounded_cached_diff_option(option: &str) -> bool {
    matches!(
        option,
        "--cached"
            | "--staged"
            | "HEAD"
            | "--check"
            | "--stat"
            | "--numstat"
            | "--shortstat"
            | "--summary"
            | "--name-only"
            | "--name-status"
            | "--patch"
            | "-p"
            | "--quiet"
            | "--exit-code"
            | "--no-color"
            | "--color=never"
            | "--no-ext-diff"
            | "--no-textconv"
    ) || option
        .strip_prefix("-U")
        .or_else(|| option.strip_prefix("--unified="))
        .is_some_and(|lines| {
            !lines.is_empty() && lines.len() <= 6 && lines.bytes().all(|b| b.is_ascii_digit())
        })
}

/// An operand that git reads as a pathspec rather than as a revision. A `:`
/// prefix (`:!vendor`, `:^docs`) can only be a pathspec, because a ref name
/// cannot carry a colon. Anything else has to name an entry that is already
/// there, which is the only way git itself tells a path from a revision:
/// `git diff --cached origin/main` compares against a branch and keeps the
/// index owner, while `git diff --cached web/package.json` narrows the same
/// staged read the `--` form already admits. Without a known working
/// directory nothing can be shown present, so the operand is not bounded.
fn bounded_cached_diff_pathspec(operand: &str, directory: Option<&std::path::Path>) -> bool {
    if operand.is_empty() || operand.starts_with('-') {
        return false;
    }
    if operand.starts_with(':') {
        return true;
    }
    // `symlink_metadata` rather than `exists`: a broken symlink is still an
    // entry git sees, and any other error (an unreadable parent) refuses.
    directory.is_some_and(|directory| directory.join(operand).symlink_metadata().is_ok())
}

/// The directory git resolves a bare operand against. A `-C <dir>` route moves
/// it there, so an operand that is present beside the shell's own working
/// directory proves nothing about the repository git actually reads; a relative
/// route needs that working directory to resolve at all.
fn operand_directory(
    cwd: Option<&str>,
    route: Option<&str>,
    home_dir: Option<&str>,
) -> Option<std::path::PathBuf> {
    let Some(route) = route else {
        return cwd.map(std::path::PathBuf::from);
    };
    let route = if route == "~" {
        std::path::PathBuf::from(home_dir?)
    } else if let Some(relative) = route.strip_prefix("~/") {
        std::path::Path::new(home_dir?).join(relative)
    } else {
        std::path::PathBuf::from(route)
    };
    if route.is_absolute() {
        return Some(route);
    }
    cwd.map(|cwd| std::path::Path::new(cwd).join(route))
}

/// Where an admitted read's bare operands resolve. A `--git-dir` route
/// reads a repository that need not be the one around that directory, so it
/// has no operand directory a pathspec proof can rely on.
pub(super) fn read_operand_directory(
    arguments: &[String],
    context: crate::pretool::PathContext<'_>,
) -> Option<std::path::PathBuf> {
    let (rest, route) = routed_with_route(arguments, context, true)?;
    let global = &arguments[..arguments.len() - rest.len()];
    if global
        .iter()
        .any(|argument| argument == "--git-dir" || argument.starts_with("--git-dir="))
    {
        return None;
    }
    operand_directory(context.cwd, route.as_deref(), context.home_dir)
}

/// A staged-index diff that prints to stdout like `git diff HEAD`, which the
/// ordinary diff proof already admits. The staged content is no more private
/// than the working tree beside it, so the shared read proof (configuration
/// probe, textconv and sensitive-pathspec screens) decides it. Forms that
/// write a file or compare against another revision keep the index owner.
///
/// Trailing pathspecs are read the same way whether or not a `--` separates
/// them, so the bare form is bounded on the same terms: every argument up to
/// the first operand has to shape the output, and every operand from there on
/// has to be a present in-tree pathspec. `directory` is where git resolves
/// those operands: where the segment's native proofs ran, or the `-C` route it
/// entered first.
/// `-G` and `-S` with their patterns only choose which staged files are
/// reported, so they are set aside before the rest is bounded.
fn bounded_cached_diff(arguments: &[String], directory: Option<&std::path::Path>) -> bool {
    let Some(arguments) = crate::sfrs_git_cached_diff::without_search_filters(arguments) else {
        return false;
    };
    let operands: Vec<&String> = arguments
        .iter()
        .take_while(|argument| argument.as_str() != "--")
        .skip_while(|argument| bounded_cached_diff_option(argument))
        .collect();
    operands.len() <= 16
        && operands
            .iter()
            .all(|operand| bounded_cached_diff_pathspec(operand, directory))
}

/// Whether a `symbolic-ref` form only reads the ref it names. The one-operand
/// spelling prints where a symbolic ref points; a second operand makes Git
/// write that ref instead, and `-d` deletes it.
pub(super) fn symbolic_ref_read(rest: &[String]) -> bool {
    let mut operands = rest.iter().filter(|argument| {
        !matches!(
            argument.as_str(),
            "-q" | "--quiet" | "--short" | "--recurse" | "--no-recurse"
        )
    });
    let Some(first) = operands.next() else {
        return false;
    };
    !first.starts_with('-') && operands.next().is_none()
}

/// Whether a `check-mailmap` form reads only the repository's own mailmap.
/// The contacts it translates are plain text, and `--stdin` reads them from
/// the pipe, but `--mailmap-file` names any file on disk and `--mailmap-blob`
/// any object, so neither spelling is this read.
pub(super) fn mailmap_read(rest: &[String]) -> bool {
    rest.iter().all(|argument| {
        let option = argument.split('=').next().unwrap_or(argument);
        match option {
            "--stdin" => true,
            _ => !option.starts_with('-'),
        }
    })
}

/// Whether an `interpret-trailers` form only filters the message it was
/// handed. Git applies the repository's `trailer.*` configuration unless it
/// is told not to, and a `trailer.<token>.command` runs its program on every
/// invocation while a `trailer.<token>.cmd` runs on the token a `--trailer`
/// names, so any spelling that applies that configuration can run a program
/// the repository chose. `--only-input` turns the whole of it off and
/// `--parse` implies `--only-input`, so the read is the spelling that carries
/// one of them. `--in-place` and a file operand open a path besides, and both
/// keep their review for that reason too.
pub(super) fn trailers_read(rest: &[String]) -> bool {
    let mut applies_configuration = true;
    for argument in rest {
        match argument.as_str() {
            "--only-input" | "--parse" => applies_configuration = false,
            // These shape the printed message, name neither a file nor a
            // program, and take no value.
            "--only-trailers" | "--unfold" | "--trim-empty" | "--divider" | "--no-divider" => {}
            // `--in-place`, a file operand, `--`, `--no-only-input` and any
            // option this grammar does not know keep their review.
            _ => return false,
        }
    }
    !applies_configuration
}

fn read_only_plumbing(arguments: &[String]) -> bool {
    let Some((command, rest)) = arguments.split_first() else {
        return false;
    };
    // Git ignores aliases that shadow built-ins, so these names always run the
    // read-only built-in. Forms that read arbitrary files, run configured
    // drivers, touch the network, or write are excluded.
    match command.as_str() {
        "rev-parse" | "merge-base" | "show-ref" | "ls-tree" | "for-each-ref" => true,
        // `name-rev` prints the names a commit is reachable by, `show-branch`
        // the commits two branches do not share, and `check-ref-format`
        // answers about the spelling of a name without opening a repository
        // at all. None of the three writes, reaches the network, or defines
        // an option that names a program or an output file.
        "name-rev" | "show-branch" | "check-ref-format" => true,
        // `var` prints a logical variable, `patch-id` an id for the diff on
        // its stdin and `stripspace` the cleaned-up message on its stdin.
        // None opens a working-tree file, writes, or defines an option that
        // names a program.
        "var" | "patch-id" | "stripspace" => true,
        "check-mailmap" => mailmap_read(rest),
        "interpret-trailers" => trailers_read(rest),
        "cat-file" => crate::pretool::git_object_reads::read_form(command, rest),
        // These listings only print, and their grammars already exclude the
        // forms that run a configured program; the read proof still decides.
        "shortlog" | "check-ignore" | "count-objects" | "check-attr" | "fsck"
        | "sparse-checkout" => crate::pretool::git_listing_reads::read_form(command, rest),
        "verify-commit" | "verify-tag" => crate::pretool::git_history_reads::verify_read_form(rest),
        "rev-list" => !rest.iter().any(|argument| {
            matches!(argument.as_str(), "--output" | "-o") || argument.starts_with("--output=")
        }),
        "symbolic-ref" => symbolic_ref_read(rest),
        "config" if crate::pretool::git_config_reads::read_form(rest).is_some() => true,
        "config" => {
            let mut reads = false;
            for argument in rest {
                let option = argument.split('=').next().unwrap_or(argument);
                match option {
                    "--get" | "--get-all" | "--get-regexp" | "--get-urlmatch" | "--list" | "-l" => {
                        reads = true;
                    }
                    "--local" | "--global" | "--system" | "--worktree" | "--show-origin"
                    | "--show-scope" | "--name-only" | "--null" | "-z" | "--type" | "--bool"
                    | "--int" | "--path" | "--default" | "--includes" | "--no-includes" => {}
                    _ if option.starts_with('-') => return false,
                    _ => {}
                }
            }
            reads
        }
        _ => false,
    }
}

pub(super) fn inspection_arguments<'a>(
    arguments: &'a [String],
    context: crate::pretool::PathContext<'_>,
) -> Option<&'a [String]> {
    let remaining = routed(arguments, context, true)?;
    let subcommand = remaining.first().map(String::as_str);
    let admitted = match subcommand {
        Some(
            "status" | "diff" | "diff-files" | "diff-index" | "diff-tree" | "log" | "whatchanged"
            | "range-diff" | "cherry" | "show" | "blame" | "annotate" | "describe" | "reflog"
            | "branch" | "hash-object" | "rev-parse" | "merge-base" | "ls-files" | "remote"
            | "worktree" | "config" | "grep" | "ls-tree" | "cat-file" | "show-ref" | "for-each-ref"
            | "rev-list" | "shortlog" | "check-ignore" | "count-objects" | "check-attr" | "fsck"
            | "name-rev" | "show-branch" | "check-ref-format" | "var" | "patch-id" | "stripspace",
        ) => true,
        // Both also have a spelling that opens a file the caller names, so
        // each is admitted only on the grammar that reads its own pipe.
        Some("check-mailmap") => mailmap_read(&remaining[1..]),
        Some("interpret-trailers") => trailers_read(&remaining[1..]),
        // A second operand turns the ref read into a ref write, so the
        // printing form is admitted on its own grammar.
        Some("symbolic-ref") => symbolic_ref_read(&remaining[1..]),
        // A tag listing, a clean preview and a patch check only print, but the
        // same three subcommands also write a tag, remove a file and patch the
        // tree, so each is admitted only in the spelling its own grammar
        // proves.
        Some("tag") => crate::pretool::git_tag_listing::is_listing(&remaining[1..]),
        Some("clean") => crate::pretool::git_clean_preview::is_dry_run(&remaining[1..]),
        Some("apply") => crate::pretool::git_apply_check::is_check_only(&remaining[1..]),
        // Without `-p` a three-way merge writes over its first file, so only
        // the printing spelling is admitted.
        Some("merge-file") => crate::pretool::git_merge_file_read::is_read_only(&remaining[1..]),
        // Every merge-tree spelling but the `--write-tree` check of two
        // commits is outside the grammar.
        Some("merge-tree") => crate::pretool::git_merge_tree_read::read_form(&remaining[1..]),
        // `stash` reaches the worktree in every spelling but the two that
        // print: a listing and a `show` of one entry.
        Some("stash") => crate::pretool::git_stash_reads::read_form(&remaining[1..]),
        Some("submodule") => crate::pretool::git_submodule_reads::read_form(&remaining[1..]),
        // A bisect session, a commit's notes and the replacement refs each
        // print in one grammar and write in every other, so each is admitted
        // only in that grammar.
        Some(record @ ("bisect" | "notes" | "replace")) => {
            crate::pretool::git_side_record_reads::read_form(record, &remaining[1..])
        }
        // `sparse-checkout` prints in one spelling; `verify-commit`/`verify-tag`
        // verify signatures through the configuration probe.
        Some("sparse-checkout") => {
            crate::pretool::git_listing_reads::read_form("sparse-checkout", &remaining[1..])
        }
        Some("verify-commit" | "verify-tag") => {
            crate::pretool::git_history_reads::verify_read_form(&remaining[1..])
        }
        _ => false,
    };
    admitted.then_some(remaining)
}

pub(super) fn fetch_origin_shaped(arguments: &[String]) -> bool {
    git_fetch::origin_shaped_arguments(arguments)
}

/// Whether a refresh's operands name a reach the proof can follow, and whether
/// that reach is every configured remote rather than `origin` alone.
pub(super) fn fetch_reach(arguments: &[String]) -> Option<bool> {
    git_fetch::reach(arguments).map(|reach| reach == git_fetch::Reach::EveryRemote)
}

/// Whether a refspec updates only the tracking ref of the branch it reads.
pub(super) fn tracks_same_branch(value: &str) -> bool {
    git_fetch::tracks_same_branch(value)
}

/// The arguments of a remote operation with the inline GitHub CLI login
/// helpers of a push left out. The helper only picks which GitHub account the
/// push signs in as; the native push proof checks that origin is GitHub and
/// that `gh` is a trusted binary, so it names the push no less exactly than
/// the bare form. Any other helper stays and keeps the rule uncertain.
fn remote_arguments(arguments: &[String], command: &str) -> Vec<String> {
    let mut kept = Vec::with_capacity(arguments.len());
    let mut index = 0;
    while let Some(argument) = arguments.get(index) {
        if command == "push" && argument == "-c" {
            if let Some(setting) = arguments.get(index + 1) {
                if crate::pretool::git_push_inline_setting(setting) {
                    index += 2;
                    continue;
                }
            }
        }
        kept.push(argument.clone());
        index += 1;
    }
    kept
}

pub(super) fn routed_arguments<'a>(
    arguments: &'a [String],
    context: crate::pretool::PathContext<'_>,
) -> Option<&'a [String]> {
    routed(arguments, context, false)
}

/// `inspection` additionally admits read-only routing and hardening options
/// (`--git-dir=<bare repository>`, a `core.hooksPath` that names no hooks)
/// that proofs for operations which run hooks must keep refusing.
fn routed<'a>(
    arguments: &'a [String],
    context: crate::pretool::PathContext<'_>,
    inspection: bool,
) -> Option<&'a [String]> {
    routed_with_route(arguments, context, inspection).map(|(rest, _)| rest)
}

/// [`routed`] plus the last `-C <dir>` the prefix entered. Git resolves a bare
/// operand against that directory rather than against the shell's own working
/// directory, so a proof over such an operand has to be taken there.
fn routed_with_route<'a>(
    arguments: &'a [String],
    context: crate::pretool::PathContext<'_>,
    inspection: bool,
) -> Option<(&'a [String], Option<std::borrow::Cow<'a, str>>)> {
    let mut route = None;
    let mut index = 0;
    let mut saw_change_directory = false;
    let mut saw_git_dir = false;
    let mut without_repository = false;
    while let Some(argument) = arguments.get(index) {
        if matches!(
            argument.as_str(),
            "-P" | "--no-pager" | "--no-optional-locks"
        ) {
            index += 1;
            continue;
        }
        // Neither of these chooses a program or moves the repository Git
        // reads. `--no-replace-objects` turns off the replacement refs, so
        // Git reports the objects it actually stores, and
        // `--literal-pathspecs` turns off pathspec magic, so a pathspec
        // reaches the one path it spells rather than the set a wildcard or a
        // `:(exclude)` prefix would widen it to. A proof taken over the words
        // after them reads the same operation either way.
        if matches!(
            argument.as_str(),
            "--no-replace-objects" | "--literal-pathspecs"
        ) {
            index += 1;
            continue;
        }
        if argument == "-c" {
            let (key, value) = arguments.get(index + 1)?.split_once('=')?;
            if !inline_setting_is_inert(key, value, inspection, context, arguments) {
                return None;
            }
            index += 2;
            continue;
        }
        let git_dir = match argument.as_str() {
            "--git-dir" if inspection => {
                index += 1;
                Some(arguments.get(index)?.as_str())
            }
            _ => argument.strip_prefix("--git-dir=").filter(|_| inspection),
        };
        if let Some(git_dir) = git_dir {
            // A repository named by `--git-dir` is a read route like `-C`.
            if saw_change_directory
                || saw_git_dir
                || !crate::pretool::safe_directory_target(git_dir)
                || !crate::pretool::git_dir_route_within_scope(git_dir, context)
            {
                return None;
            }
            saw_git_dir = true;
            index += 1;
            continue;
        }
        let target = if argument == "-C" {
            if saw_git_dir {
                return None;
            }
            index += 1;
            arguments.get(index)?.as_str()
        } else {
            break;
        };
        // `$HOME` and `${HOME}` reach the shell as the directory `~` names.
        // `home_targets_unquoted` has already turned back a segment that
        // keeps either spelling literal, so the route proofs below read the
        // one spelling they already prove.
        let target: std::borrow::Cow<'a, str> =
            match crate::pretool::directory_targets::home_variable::tilde_spelling(target) {
                Some(spelling) => {
                    // The expansion is split and globbed where `~` is
                    // neither, so a home Git would not receive as one word
                    // turns `-C $HOME/x` into options the tilde never named.
                    if !crate::pretool::directory_targets::home_variable::home_expands_to_one_word(
                        context.home_dir,
                    ) {
                        return None;
                    }
                    std::borrow::Cow::Owned(spelling)
                }
                None => std::borrow::Cow::Borrowed(target),
            };
        if saw_change_directory && !std::path::Path::new(target.as_ref()).is_absolute() {
            return None;
        }
        // A read that discovers no repository below `-C` only prints an
        // error, so it needs no repository proof. Operations that write still
        // have to land in a checkout the route proofs admit.
        if !crate::pretool::safe_directory_target(&target) {
            return None;
        }
        if !crate::pretool::git_route_within_workspace(&target, context) {
            if !(inspection && crate::pretool::git_route_without_repository(&target, context)) {
                return None;
            }
            without_repository = true;
        }
        // Like `cd`, an absolute Windows target must be its exact canonical
        // spelling. A route that only prints `fatal:` is admitted for a
        // directory that is not there, which has no canonical spelling of its
        // own, so there the proof holds the deepest name that does exist.
        #[cfg(windows)]
        if std::path::Path::new(target.as_ref()).is_absolute()
            && !if without_repository {
                crate::pretool::directory_targets::exact_drive_target_with_absent_tail(&target)
            } else {
                crate::pretool::directory_targets::exact_existing_drive_target(&target)
            }
        {
            return None;
        }
        saw_change_directory = true;
        route = Some(target);
        index += 1;
    }
    let rest = arguments.get(index..)?;
    if without_repository && crate::pretool::reads_without_repository(rest) {
        return None;
    }
    Some((rest, route))
}

/// The owner a read subcommand answers to when it has no declarative rule of
/// its own.
///
/// `diff-tree`, `diff-index`, `diff-files` and `range-diff` print the
/// comparison `diff` owns, `cherry` lists the commits `log` owns,
/// `whatchanged` is `log` with each commit's raw diff attached, and `annotate`
/// is `blame` in another output format, built from the same walk and reading
/// the same `blame.*` settings. Without this each would fall to the catch-all
/// below, which leaves every git rule uncertain and sends an ordinary read to
/// review; naming the owner instead keeps the permission a user disables
/// working on the spelling they disabled it for.
fn read_owner(command: &str) -> &str {
    match command {
        "diff-tree" | "diff-index" | "diff-files" | "range-diff" => "diff",
        "cherry" | "whatchanged" => "log",
        "annotate" => "blame",
        other => other,
    }
}

/// `routes` is where a `-C` resolves, `proof_context` where native proofs ran.
pub(super) fn observe_routed(
    segment: &CommandSegmentV1,
    index: usize,
    result: &mut CompatibilityObservations,
    routes: &Routes<'_>,
    proof_context: crate::pretool::PathContext<'_>,
) {
    let arguments = &segment.arguments;
    if arguments
        .first()
        .is_some_and(|argument| matches!(argument.as_str(), "--help" | "--version" | "-h"))
    {
        return;
    }
    let Some(command_index) = command_index(arguments) else {
        // An unknown global option may consume a token that looks like a
        // subcommand. Admit no native no-match for any of the affected owners.
        for (_, rule) in RULES {
            result.rule(rule, index, true);
        }
        return;
    };
    let command = arguments[command_index].as_str();
    let inspection = routes
        .admitted(arguments, inspection_arguments)
        .filter(|_| crate::pretool::directory_targets::drive_targets_quoted(segment))
        .filter(|_| crate::pretool::directory_targets::home_targets_unquoted(segment));
    // A remote operation behind proven `-C` routes names its subcommand
    // exactly, like the bare form; its own floors then apply.
    let routed_remote = command_index != 0
        && matches!(command, "push" | "fetch" | "pull")
        && routes
            .admitted(&remote_arguments(arguments, command), routed_arguments)
            .filter(|_| crate::pretool::directory_targets::drive_targets_quoted(segment))
            .filter(|_| crate::pretool::directory_targets::home_targets_unquoted(segment))
            .is_some_and(|remaining| remaining.first().map(String::as_str) == Some(command));
    let plumbing = (command_index == 0 && read_only_plumbing(arguments))
        || inspection.is_some_and(read_only_plumbing);
    if plumbing {
        // The command stays read-only, but a disabled Git permission or
        // extension can still block it.
        result.permission("command.git.permission.ls-files", index, false);
    }
    // A proven pure listing is read-only inspection, not branch mutation.
    let branch_listing = command == "branch"
        && inspection.is_some_and(|remaining| {
            crate::pretool::git_branch_listing::is_listing(&remaining[1..])
        });
    // Printing object ids of named files writes nothing to the repository.
    let hash_read = command == "hash-object"
        && inspection.is_some_and(|remaining| {
            crate::pretool::git_hash_object::read_operands(&remaining[1..]).is_some()
        });
    // `init` is a built-in, so no alias can replace it. Creating a repository
    // in the current directory or one target without `..` with only a quiet flag
    // or an initial branch name touches none of the porcelain owners above;
    // the native proof still decides the target. Templates, separate git
    // directories and other options keep every owner uncertain.
    let plain_init = command_index == 0
        && command == "init"
        && (crate::pretool::init_arguments(&arguments[1..]).is_some()
            || crate::pretool::git_init_target::target(&arguments[1..])
                .is_some_and(crate::pretool::git_init_target::plain_target));
    // A proven listing of what `origin` advertises reads the remote and
    // writes nothing locally, so it owns no porcelain rule. The hook's native
    // proof already checked this repository's origin, transport and
    // credential helpers for exactly this segment; an unproven listing falls
    // through to the review below.
    let remote_listing =
        command == "ls-remote" && crate::pretool::verified_origin_operation(segment, proof_context);
    if remote_listing {
        // Read-only, but a disabled Git permission or extension can still
        // block it, as it can the fetch that reaches the same remote.
        result.permission("command.git.permission.fetch", index, false);
    }
    // A plain configuration write sets a key Git never runs; its own proof
    // still decides the repository.
    let plain_config_write = command == "config"
        && crate::pretool::directory_targets::drive_targets_quoted(segment)
        && crate::pretool::directory_targets::home_targets_unquoted(segment)
        && routes
            .admitted(arguments, routed_arguments)
            .is_some_and(|remaining| {
                remaining.first().map(String::as_str) == Some("config")
                    && crate::pretool::git_config_reads::writes::plain_write(&remaining[1..])
                        .is_some()
            });
    if plumbing
        || plain_config_write
        || remote_listing
        || branch_listing
        || hash_read
        || plain_init
        || (command_index == 0 && bounded_inspection(arguments))
        || inspection.is_some_and(bounded_inspection)
    {
        return;
    }
    if let Some((_, rule)) = RULES.iter().find(|(name, _)| *name == read_owner(command)) {
        // Attribution is deliberately stronger than legacy Python's inert
        // matcher=None porcelain entries: disabling a permission must work.
        result.rule(
            rule,
            index,
            command_index != 0 && inspection.is_none() && !routed_remote,
        );
    } else if !matches!(
        // `git stage` is `git add` under Git's own documented second name, so
        // it reaches the same declarative owner. Reading the word literally
        // left it unowned here, and every Git rule was attributed as
        // uncertain instead: a full Git Allow settled all of them and the
        // shipped default permissions did not, so a user with the Git
        // extension enabled had `git add -A` run and `git stage -A` ask.
        canonical_subcommand(command),
        "switch"
            | "checkout"
            | "restore"
            | "stash"
            | "add"
            | "commit"
            | "mv"
            | "rm"
            | "tag"
            | "clean"
            | "rebase"
            | "merge"
            | "cherry-pick"
            | "revert"
            | "reset"
    ) {
        // Those fixed built-ins already have declarative owners. Aliases and
        // helper/plumbing commands have no proved compatibility/control owner
        // in this tranche, even when another native classifier calls them safe.
        for (_, rule) in RULES {
            result.rule(rule, index, true);
        }
    }
    if command == "fetch" {
        // Repository/configuration bindings are unavailable in
        // CanonicalCommandV1, so Guard still never proves the fetch benign.
        // A plain named-origin refresh is a definite review rule, though, so an
        // explicit Allow of its permission can settle it. Every wrapped,
        // option-prefixed, URL, or otherwise non-exact form stays uncertain.
        // The hook's native proof already checked the repository's origin,
        // transport, credential helpers and hooks for exactly this segment.
        // A trailing `2>&1` only merges the fetch's progress into stdout.
        let stripped = crate::pretool::without_stderr_merge(segment);
        let refresh = stripped.as_ref().unwrap_or(segment);
        let plain = git_fetch::plain_refresh(refresh, command_index).is_some()
            || (routed_remote && git_fetch::routed_refresh(refresh, command_index).is_some());
        if !(plain && crate::pretool::verified_origin_operation(refresh, proof_context)) {
            result.rule("command.git.unverified-fetch", index, !plain);
        }
    }
    // `diff-index --cached` prints the same staged content `diff --cached`
    // does, so it answers to the same index owner.
    if matches!(command, "diff" | "diff-index")
        && arguments[command_index + 1..]
            .iter()
            .take_while(|argument| argument.as_str() != "--")
            .any(|argument| matches!(argument.as_str(), "--cached" | "--staged"))
        && !inspection.is_some_and(|remaining| {
            let route = routes
                .admitted(arguments, |words, at| routed_with_route(words, at, true))
                .and_then(|(_, route)| route);
            routes.run_in(arguments).all(|at| {
                bounded_cached_diff(
                    &remaining[1..],
                    operand_directory(at.cwd, route.as_deref(), at.home_dir).as_deref(),
                )
            })
        })
    {
        result.rule("command.git.index-inspection", index, true);
    }
}

#[cfg(test)]
#[path = "git_tests.rs"]
mod tests;
