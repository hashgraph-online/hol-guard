//! What an explicit Git extension Allow may settle.
//!
//! The Allow is consent to the command Guard can read. Configuration that
//! makes Git run a program (a shell alias, a pager, a credential helper, an
//! included config file) carries text the shell interprets later, and
//! `--config-env` or `GIT_CONFIG_*` take the value from somewhere Guard never
//! sees, so those shapes keep the native decision instead.

use crate::CommandSegmentV1;

#[path = "git_allow_scope/checkout_index.rs"]
mod checkout_index;
pub(crate) use checkout_index::writes_work_tree_only as checkout_index_writes_work_tree_only;

/// Sections in which no setting names a program, a config file, a filter or
/// a hook template for Git to run (`init.templateDir` copies hooks, so `init`
/// is not one).
const INERT_SECTIONS: &[&str] = &[
    "advice",
    "author",
    "blame",
    "branch",
    "checkout",
    "color",
    "column",
    "commit",
    "committer",
    "fetch",
    "gc",
    "grep",
    "http",
    "i18n",
    "log",
    "maintenance",
    "push",
    "rebase",
    "status",
    "tag",
    "user",
];

/// Inert settings in sections that also hold program-valued settings
/// (`core.pager`, `diff.external`, `merge.<driver>.driver`, ...).
const INERT_KEYS: &[&str] = &[
    "core.abbrev",
    "core.autocrlf",
    "core.commentchar",
    "core.eol",
    "core.filemode",
    "core.ignorecase",
    "core.longpaths",
    "core.precomposeunicode",
    "core.preloadindex",
    "core.quotepath",
    "core.safecrlf",
    "core.symlinks",
    "core.untrackedcache",
    "core.whitespace",
    "diff.algorithm",
    "diff.colormoved",
    "diff.context",
    "diff.indentheuristic",
    "diff.mnemonicprefix",
    "diff.noprefix",
    "diff.relative",
    "diff.renames",
    "init.defaultbranch",
    "merge.conflictstyle",
    "merge.ff",
    "merge.log",
    "protocol.version",
    "pull.ff",
    "pull.rebase",
];

/// Git built-ins whose program-running options the scan below holds, so an
/// explicit Git Allow may settle uncertainty about them.
///
/// A user who allows Git means Git, not the porcelain subset. Plumbing is the
/// same program reading the same repository, so `git whatchanged`, `git fsck`
/// and `git verify-pack` belong here next to `git log`; leaving them out is
/// what makes an Allow stop partway through ordinary work.
///
/// Anything else keeps its review, and the reasons are these:
///
/// - Starts a program the user configured rather than Git: `credential*`,
///   `difftool`, `mergetool`, `hook`, `remote-ext`, `remote-fd`, `instaweb`,
///   `web--browse`, `send-email`, `citool`, `gui`, `filter-branch`, `help`
///   (which opens a pager or a browser), and the `p4`, `svn` and `cvs*`
///   bridges.
/// - Serves or consumes whatever a peer sends: `upload-pack`,
///   `upload-archive*`, `receive-pack`, `send-pack`, `fetch-pack`,
///   `fast-import`, `daemon`, `http-backend`, `shell`.
/// - Keeps running, or installs a schedule: `fsmonitor--daemon`,
///   `maintenance`.
/// - Packages configuration and environment into a report: `bugreport`,
///   `diagnose`.
/// - Runs a further Git command this contract never read: `for-each-repo`,
///   `submodule--helper`.
/// - Rewrites history wholesale: `replay`.
/// - Runs a program named on its own command line: `merge-index`, which
///   executes its first operand once per unmerged path.
/// - Writes to a destination this contract never read, so an Allow would
///   carry the same escape `git archive -o` keeps its review for: `bundle`,
///   `checkout-index` with `--prefix` or an option this contract does not
///   know, `index-pack`, `mailinfo`, `mailsplit`, `merge-file`,
///   `pack-objects`, and the `checkout--worker` helper that takes its paths
///   from a pipe.
/// - Spells a command whose floors read only the other spelling: `init-db`,
///   where the `init` template and destination checks never see the alias.
///
/// `git <name>` resolving to a `git-<name>` on `PATH` is not a built-in and
/// is never settled here.
const SETTLEABLE_SUBCOMMANDS: &[&str] = &[
    "add",
    "am",
    "annotate",
    "apply",
    "archive",
    "backfill",
    "bisect",
    "blame",
    "branch",
    "cat-file",
    "check-attr",
    "check-ignore",
    "check-mailmap",
    "check-ref-format",
    "checkout",
    "cherry",
    "cherry-pick",
    "clean",
    "clone",
    "column",
    "commit",
    "commit-graph",
    "commit-tree",
    "config",
    "count-objects",
    "describe",
    "diff",
    "diff-files",
    "diff-index",
    "diff-pairs",
    "diff-tree",
    "fast-export",
    "fetch",
    "fmt-merge-msg",
    "for-each-ref",
    "format-patch",
    "fsck",
    "fsck-objects",
    "gc",
    "get-tar-commit-id",
    "grep",
    "hash-object",
    "init",
    "interpret-trailers",
    "last-modified",
    "log",
    "ls-files",
    "ls-remote",
    "ls-tree",
    "merge",
    "merge-base",
    "merge-ours",
    "merge-recursive",
    "merge-recursive-ours",
    "merge-recursive-theirs",
    "merge-subtree",
    "merge-tree",
    "mktag",
    "mktree",
    "multi-pack-index",
    "mv",
    "name-rev",
    "notes",
    "pack-redundant",
    "pack-refs",
    "patch-id",
    "pickaxe",
    "prune",
    "prune-packed",
    "pull",
    "push",
    "range-diff",
    "read-tree",
    "rebase",
    "reflog",
    "refs",
    "remote",
    "replace",
    "repo",
    "rerere",
    "reset",
    "restore",
    "rev-list",
    "rev-parse",
    "revert",
    "rm",
    "shortlog",
    "show",
    "show-branch",
    "show-index",
    "show-ref",
    "sparse-checkout",
    "stage",
    "stash",
    "status",
    "stripspace",
    "submodule",
    "switch",
    "symbolic-ref",
    "tag",
    "unpack-file",
    "unpack-objects",
    "update-index",
    "update-ref",
    "update-server-info",
    "var",
    "verify-commit",
    "verify-pack",
    "verify-tag",
    "version",
    "whatchanged",
    "worktree",
    "write-tree",
];

/// Merge strategies built into Git. Any other `-s <name>` runs a
/// `git-merge-<name>` program from the exec path or `PATH`.
const BUILTIN_STRATEGIES: &[&str] = &["ort", "recursive", "resolve", "octopus", "ours", "subtree"];

/// Whether a Git segment's subcommand is one an explicit Allow may settle
/// uncertainty about.
pub(crate) fn subcommand_settles_uncertainty(segment: &CommandSegmentV1) -> bool {
    let Some(index) = super::command_index(&segment.arguments) else {
        return false;
    };
    match segment.arguments.get(index).map(String::as_str) {
        Some("checkout-index") => {
            checkout_index::writes_work_tree_only(&segment.arguments[index + 1..])
        }
        Some(command) => SETTLEABLE_SUBCOMMANDS.contains(&command),
        None => false,
    }
}

/// Whether a Git segment carries configuration or options that can make Git
/// run a program Guard cannot read: any alias, a program-valued or unknown
/// key from `-c`, any non-inert key from `--config-env`, `--exec-path`, a
/// `GIT_*` environment prefix other than the commit identity, or a
/// subcommand option naming a local program. Unknown keys and unparseable
/// global options fail closed.
pub(crate) fn runs_configured_program(segment: &CommandSegmentV1) -> bool {
    // The same normalised name the compatibility observer routes on, so
    // `/usr/bin/git`, `git.exe` and `GIT` are judged too.
    if crate::command_compatibility::basename(segment) != "git" {
        return false;
    }
    if segment
        .environment_names
        .iter()
        .any(|name| !crate::command_compatibility::inert_git_environment_name(name))
    {
        return true;
    }
    let arguments = &segment.arguments;
    let Some(command_index) = super::command_index(arguments) else {
        return true;
    };
    let mut index = 0;
    while index < command_index {
        let argument = arguments[index].as_str();
        let (setting, from_environment) = if argument == "-c" || argument == "--config-env" {
            index += 1;
            (arguments.get(index).map(String::as_str), argument != "-c")
        } else if let Some(setting) = argument.strip_prefix("--config-env=") {
            (Some(setting), true)
        } else if let Some(setting) = argument.strip_prefix("-c").filter(|rest| !rest.is_empty()) {
            (Some(setting), false)
        } else if argument.starts_with("--exec-path") {
            return true;
        } else {
            index += 1;
            continue;
        };
        index += 1;
        let Some(setting) = setting else {
            return true;
        };
        if config_setting_runs_program(setting, from_environment) {
            return true;
        }
    }
    subcommand_runs_program(&arguments[command_index..])
}

/// `-c <key>` sets the boolean true. `--config-env=<key>=<variable>` names a
/// variable, not the value.
fn config_setting_runs_program(setting: &str, from_environment: bool) -> bool {
    let (key, value) = setting.split_once('=').unwrap_or((setting, "true"));
    setting_runs_program(
        &key.to_ascii_lowercase(),
        (!from_environment).then_some(value),
    )
}

/// Subcommand options that make Git run a program locally: the pack programs
/// of a local transport, `--exec`, hook templates for a new repository,
/// settings `clone` writes into the repository it creates, and the shell text
/// that `rebase -x`, `difftool -x`, `filter-branch`, `submodule foreach` and
/// `bisect run` execute, the viewer `bisect visualize` opens, a pager `grep -O` opens, and merge strategies that
/// are not built in. Git accepts any unambiguous prefix of a long option,
/// so prefixes count too. A `--` can be the value of an option this scan does
/// not model, so words after it are scanned as well and a path that looks
/// like one of these options is held.
fn subcommand_runs_program(arguments: &[String]) -> bool {
    let Some((command, rest)) = arguments.split_first() else {
        return false;
    };
    let command = command.as_str();
    let operand = || {
        rest.iter()
            .map(String::as_str)
            .find(|a| !a.starts_with('-'))
    };
    match command {
        "filter-branch" => return true,
        "submodule" if operand() == Some("foreach") => return true,
        "bisect" if matches!(operand(), Some("run" | "visualize" | "view")) => return true,
        _ => {}
    }
    let mut index = 0;
    while let Some(argument) = rest.get(index) {
        index += 1;
        let argument = argument.as_str();
        if let Some(long) = argument.strip_prefix("--") {
            let (name, attached) = match long.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (long, None),
            };
            let names = |option: &str| !name.is_empty() && option.starts_with(name);
            if names("upload-pack")
                || names("receive-pack")
                || names("exec")
                || (matches!(command, "clone" | "init") && names("template"))
                || (command == "grep" && names("open-files-in-pager"))
                || (matches!(command, "difftool" | "mergetool")
                    && (names("extcmd") || (name.starts_with("tool-") && names("tool-help"))))
            {
                return true;
            }
            if command == "clone" && names("config") {
                let setting = attached.or_else(|| rest.get(index).map(String::as_str));
                if attached.is_none() {
                    index += 1;
                }
                if setting.is_none_or(|setting| config_setting_runs_program(setting, false)) {
                    return true;
                }
            }
            // `git archive` resolves its format through `tar.<format>.command`
            // and `tar.<format>.remote`, and infers the format from an output
            // file's suffix when none is given, so a format this release does
            // not build in names a program the user's configuration supplies.
            if command == "archive" && (names("format") || names("output")) {
                let wants_output = names("output");
                let value = attached.or_else(|| rest.get(index).map(String::as_str));
                if attached.is_none() {
                    index += 1;
                }
                if value.is_none_or(|value| !archive_target_is_builtin(value, wants_output)) {
                    return true;
                }
            }
            if merges(command) && names("strategy") {
                let strategy = attached.or_else(|| rest.get(index).map(String::as_str));
                if attached.is_none() {
                    index += 1;
                }
                if strategy.is_none_or(|strategy| !BUILTIN_STRATEGIES.contains(&strategy)) {
                    return true;
                }
            }
            // Push and server options carry text for the remote, even `--`.
            if attached.is_none() && (names("push-option") || names("server-option")) {
                index += 1;
            }
            continue;
        }
        let Some(cluster) = argument.strip_prefix('-').filter(|rest| !rest.is_empty()) else {
            continue;
        };
        // Short flags that run a program, and those that take a value, which
        // ends the cluster. `-u <program>` is `--upload-pack` for clone and
        // ls-remote; for push, fetch and pull it sets the upstream or updates
        // HEAD. Rebase `-S` takes its key only when attached.
        let (holding, valued) = match command {
            "clone" => ("u", "cobj"),
            "ls-remote" => ("u", "o"),
            "push" | "fetch" => ("", "o"),
            "pull" => ("", "osXS"),
            "merge" => ("", "sXmFS"),
            "cherry-pick" | "revert" => ("", "XmS"),
            "rebase" => ("x", "sXCS"),
            "archive" => ("", "o"),
            "grep" => ("O", "efABCm"),
            "difftool" | "mergetool" => ("x", "t"),
            _ => continue,
        };
        for (offset, flag) in cluster.char_indices() {
            if holding.contains(flag) {
                return true;
            }
            if valued.contains(flag) {
                let attached = &cluster[offset + flag.len_utf8()..];
                let value = if attached.is_empty() && flag != 'S' {
                    index += 1;
                    rest.get(index - 1).map(String::as_str)
                } else {
                    Some(attached)
                };
                if command == "clone"
                    && flag == 'c'
                    && value.is_none_or(|setting| config_setting_runs_program(setting, false))
                {
                    return true;
                }
                if merges(command)
                    && flag == 's'
                    && value.is_none_or(|strategy| !BUILTIN_STRATEGIES.contains(&strategy))
                {
                    return true;
                }
                if command == "archive"
                    && flag == 'o'
                    && value.is_none_or(|output| !archive_target_is_builtin(output, true))
                {
                    return true;
                }
                break;
            }
        }
    }
    false
}

/// Whether an archive format, or the output file a format is inferred from,
/// names a writer Git builds in. Every other name is looked up in
/// `tar.<format>.command`, which runs whatever program the configuration
/// gives it. `tgz` and `tar.gz` are left out on purpose: Git ships them as
/// configuration that runs `gzip`, which the user's own configuration can
/// replace.
fn archive_target_is_builtin(value: &str, is_output: bool) -> bool {
    let format = if is_output {
        let lowered = value.to_ascii_lowercase();
        let name = lowered.rsplit(['/', '\\']).next().unwrap_or(&lowered);
        let Some((_, suffix)) = name.rsplit_once('.') else {
            // No suffix leaves the format at its `tar` default.
            return true;
        };
        suffix.to_owned()
    } else {
        value.to_ascii_lowercase()
    };
    matches!(format.as_str(), "tar" | "zip")
}

fn merges(command: &str) -> bool {
    matches!(
        command,
        "merge" | "pull" | "rebase" | "cherry-pick" | "revert"
    )
}

fn setting_runs_program(key: &str, value: Option<&str>) -> bool {
    let section = key.split('.').next().unwrap_or(key);
    if INERT_SECTIONS.contains(&section) || INERT_KEYS.contains(&key) {
        return false;
    }
    // Every alias is held: a shell alias runs its body through `sh`, and any
    // other expands to a subcommand and options the parser never saw.
    let Some(value) = value.filter(|_| section != "alias") else {
        return true;
    };
    let disabled = |value: &str| {
        matches!(
            value.to_ascii_lowercase().as_str(),
            "false" | "0" | "no" | "off"
        )
    };
    // Settings that switch a program off rather than name one.
    let switched_off = match key {
        "core.fsmonitor" => disabled(value),
        "core.hookspath" => super::git_hooks_path::null_hooks_path(value),
        "core.pager" => matches!(value, "" | "cat"),
        "credential.helper" => value.is_empty(),
        _ if section == "pager" => disabled(value) || matches!(value, "" | "cat"),
        _ => false,
    };
    !switched_off
}

/// Whether a Git segment runs in a repository Guard has proven: no environment
/// overrides, and every global option before the subcommand is either
/// configuration (judged by [`runs_configured_program`]) or a `-C` or
/// `--git-dir` route that verifies. Any other option, such as `--work-tree`,
/// fails closed.
pub(crate) fn repository_routes_verified(
    segment: &CommandSegmentV1,
    context: crate::pretool::PathContext<'_>,
) -> bool {
    let arguments = &segment.arguments;
    let Some(command_index) = super::command_index(arguments) else {
        return false;
    };
    let mut routes = Vec::with_capacity(arguments.len() + 1);
    let mut index = 0;
    while index < command_index {
        let argument = &arguments[index];
        if argument == "-c" || argument == "--config-env" {
            index += 2;
            continue;
        }
        if let Some(target) = argument.strip_prefix("-C").filter(|rest| !rest.is_empty()) {
            routes.push("-C".to_owned());
            routes.push(target.to_owned());
        } else if !(argument.starts_with("-c")
            || argument.starts_with("--config-env=")
            || argument.starts_with("--exec-path"))
        {
            routes.push(argument.clone());
        }
        index += 1;
    }
    let command_length = arguments.len() - command_index;
    routes.extend_from_slice(&arguments[command_index..]);
    segment.environment_names.is_empty()
        && crate::pretool::directory_targets::drive_targets_quoted(segment)
        && crate::pretool::directory_targets::home_targets_unquoted(segment)
        // `routed` stops at the first option it does not model; the routes
        // verify only when it stopped at the subcommand itself.
        && super::routed(&routes, context, true).is_some_and(|rest| rest.len() == command_length)
}

#[cfg(test)]
mod archive_format_tests {
    use super::subcommand_runs_program;

    fn runs(arguments: &[&str]) -> bool {
        let arguments: Vec<String> = arguments.iter().map(ToString::to_string).collect();
        subcommand_runs_program(&arguments)
    }

    #[test]
    fn a_built_in_archive_writer_runs_no_configured_program() {
        assert!(!runs(&["archive", "HEAD"]));
        assert!(!runs(&["archive", "--format=tar", "HEAD"]));
        assert!(!runs(&["archive", "--format", "zip", "HEAD"]));
        assert!(!runs(&["archive", "-o", "/tmp/snapshot.tar", "HEAD"]));
        assert!(!runs(&["archive", "--output=snapshot.ZIP", "HEAD"]));
    }

    #[test]
    fn an_archive_format_the_configuration_supplies_runs_a_program() {
        // `tar.<format>.command` names the program that writes the stream.
        assert!(runs(&["archive", "--format=mine", "HEAD"]));
        // Git ships `tgz` and `tar.gz` as configuration, which a user's own
        // configuration can replace.
        assert!(runs(&["archive", "--format=tgz", "HEAD"]));
        assert!(runs(&["archive", "--format=tar.gz", "HEAD"]));
        // The output suffix picks the format when none is given.
        assert!(runs(&["archive", "-o", "/tmp/snapshot.tgz", "HEAD"]));
        assert!(runs(&["archive", "--output", "snapshot.tar.gz", "HEAD"]));
        // A value the parser never sees settles nothing.
        assert!(runs(&["archive", "--format"]));
    }
}

#[cfg(test)]
#[path = "git_allow_scope/settleable_subcommand_tests.rs"]
mod settleable_subcommand_tests;
