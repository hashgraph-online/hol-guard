use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Instant;

#[path = "git_config_diff_tracked.rs"]
mod diff_tracked;
#[path = "git_config_filters.rs"]
mod filters;
#[path = "git_config_pager.rs"]
mod pager;
#[path = "git_config_textconv.rs"]
mod textconv;

pub(super) use super::git_config_trust::{clean_environment, trusted_command, trusted_launch};

const CONFIG_LIMIT: u64 = 65_536;

pub(super) fn execution_free(
    executable: &str,
    arguments: &[String],
    context: super::PathContext<'_>,
    deadline: Option<Instant>,
    execution_environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
    stdout_piped: bool,
) -> Option<bool> {
    execution_free_paging(
        executable,
        arguments,
        None,
        context,
        deadline,
        execution_environment,
        stdout_piped,
    )
}

/// What one configuration proof found, before an unanswered probe is
/// collapsed into a refusal. The two refusals are different questions: a
/// helper the probe read out of the configuration is a program Guard cannot
/// see, while a probe that never read the configuration leaves the read
/// unproven without having found anything against it. A probe that read the
/// configuration and only then could not finish belongs with the first of
/// those: whatever it already found stands.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Raw {
    /// Not a read this probe models. Another floor decides it.
    NotModelled,
    /// The probe read the configuration. `true` where the read starts no
    /// configured pager, diff driver, textconv or filter helper.
    Answered(bool),
    /// The probe never read the configuration, so nothing is proven either
    /// way and nothing was found against the read.
    Unanswered,
    /// The probe read the configuration and then could not finish proving
    /// the read inert. A helper may already be configured, so this refusal
    /// stands on what the probe found rather than on a question it never
    /// asked.
    Unproven,
}

/// [`execution_free`] while paging is proved under `pager_operation` instead
/// of the command's own name. A `stash show` diff is still a diff, but it
/// pages under `pager.stash`.
pub(super) fn execution_free_paging(
    executable: &str,
    arguments: &[String],
    pager_operation: Option<&str>,
    context: super::PathContext<'_>,
    deadline: Option<Instant>,
    execution_environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
    stdout_piped: bool,
) -> Option<bool> {
    match raw_paging(
        executable,
        arguments,
        pager_operation,
        context,
        deadline,
        execution_environment,
        stdout_piped,
    ) {
        Raw::NotModelled => None,
        Raw::Answered(proven) => Some(proven),
        // An unanswered probe proves nothing, and an unproven read is refused.
        Raw::Unanswered | Raw::Unproven => Some(false),
    }
}

/// Whether this read's refusal came from a probe that never read the
/// configuration, rather than from what the probe found once it had it. Only
/// meaningful where [`execution_free`] answered `Some(false)`. Both go
/// through one probe memo, so asking this after that call starts no second
/// Git process.
///
/// A probe that read the configuration and only then could not finish -- an
/// attribute query that failed while a filter is configured, a repository
/// inspection cut short -- is not an unanswered probe. A helper may already
/// be configured there, so that refusal is not an open question an explicit
/// allow can settle.
///
/// Two doors let an explicit allow settle such a read: the helper-context
/// review in `git_helper_context`, and the read floor's `allowable_review`,
/// whose answer `generic::git_read_settled_by_allow` turns into a plain
/// allow rather than read-only containment. Both ask this one predicate, so
/// a configuration the probe did read cannot ride an allow through either.
pub(super) fn probe_unanswered(
    executable: &str,
    arguments: &[String],
    context: super::PathContext<'_>,
    deadline: Option<Instant>,
    execution_environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
    stdout_piped: bool,
) -> bool {
    raw_paging(
        executable,
        arguments,
        None,
        context,
        deadline,
        execution_environment,
        stdout_piped,
    ) == Raw::Unanswered
}

fn raw_paging(
    executable: &str,
    arguments: &[String],
    pager_operation: Option<&str>,
    context: super::PathContext<'_>,
    deadline: Option<Instant>,
    execution_environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
    stdout_piped: bool,
) -> Raw {
    let Some(remaining) =
        crate::command_compatibility::git_inspection_arguments(arguments, context)
    else {
        return Raw::NotModelled;
    };
    let Some(operation) = remaining.first().map(String::as_str) else {
        return Raw::NotModelled;
    };
    if operation == "stash" && pager_operation.is_none() {
        // The stash proof runs two reads under two pager keys; it reports one
        // refusal for both, so an unanswered probe inside it is not told
        // apart and the whole form keeps its review.
        return match stash_execution_free(
            executable,
            arguments,
            remaining,
            context,
            deadline,
            execution_environment,
            stdout_piped,
        ) {
            Some(proven) => Raw::Answered(proven),
            None => Raw::NotModelled,
        };
    }
    // `git notes show` hands the note to `git show`, which pages under
    // `pager.show` where `pager.notes` left the choice open, so the proof runs
    // under both keys. A listing runs nothing else.
    if operation == "notes"
        && pager_operation.is_none()
        && super::git_side_record_reads::shows_a_note(&remaining[1..])
    {
        let prove = |pager: &str| {
            raw_paging(
                executable,
                arguments,
                Some(pager),
                context,
                deadline,
                execution_environment,
                stdout_piped,
            )
        };
        // A note that already pages under `pager.notes` needs no second
        // proof, exactly as the short-circuit of the two answers behaved.
        let pages = match prove("notes") {
            Raw::Answered(pages) => pages,
            other => return other,
        };
        return if pages {
            prove("show")
        } else {
            Raw::Answered(false)
        };
    }
    if !matches!(
        operation,
        "status"
            | "cherry"
            | "diff"
            | "diff-files"
            | "diff-index"
            | "diff-tree"
            | "log"
            | "whatchanged"
            | "range-diff"
            | "show"
            | "blame"
            | "annotate"
            | "describe"
            | "reflog"
            | "grep"
            | "branch"
            | "tag"
            | "clean"
            | "hash-object"
            | "config"
            | "merge-base"
            | "ls-tree"
            | "cat-file"
            | "show-ref"
            | "for-each-ref"
            | "rev-list"
            | "shortlog"
            | "check-ignore"
            | "count-objects"
            | "check-attr"
            | "fsck"
            | "sparse-checkout"
            | "rev-parse"
            | "ls-files"
            | "apply"
            | "merge-file"
            | "merge-tree"
            | "bisect"
            | "notes"
            | "replace"
            | "submodule"
            | "name-rev"
            | "show-branch"
            | "check-ref-format"
            | "symbolic-ref"
            | "var"
            | "patch-id"
            | "stripspace"
            | "check-mailmap"
            | "interpret-trailers"
            | "verify-commit"
            | "verify-tag"
    ) {
        return Raw::NotModelled;
    }
    // Other object-read forms can run drivers; their own review floors decide.
    if matches!(operation, "ls-tree" | "cat-file")
        && !super::git_object_reads::read_form(operation, &remaining[1..])
    {
        return Raw::NotModelled;
    }
    if matches!(operation, "show-ref" | "for-each-ref")
        && !super::git_ref_listings::read_form(operation, &remaining[1..])
    {
        return Raw::NotModelled;
    }
    if operation == "rev-list" && !super::git_rev_list::read_form(&remaining[1..]) {
        return Raw::NotModelled;
    }
    if matches!(operation, "blame" | "annotate" | "describe" | "reflog")
        && !super::git_history_reads::read_form(operation, &remaining[1..])
    {
        return Raw::NotModelled;
    }
    if matches!(
        operation,
        "shortlog"
            | "check-ignore"
            | "count-objects"
            | "check-attr"
            | "fsck"
            | "sparse-checkout"
            | "rev-parse"
            | "ls-files"
    ) && !super::git_listing_reads::read_form(operation, &remaining[1..])
    {
        return Raw::NotModelled;
    }
    if matches!(operation, "bisect" | "notes" | "replace")
        && !super::git_side_record_reads::read_form(operation, &remaining[1..])
    {
        return Raw::NotModelled;
    }
    // Only the status form prints; every other submodule verb moves work,
    // and the recursive walk reads configuration this probe never saw.
    if operation == "submodule" && !super::git_submodule_reads::read_form(&remaining[1..]) {
        return Raw::NotModelled;
    }
    // Only the patch check reads; every other apply writes, and its own
    // review decides it.
    if operation == "apply" && !super::git_apply_check::is_check_only(&remaining[1..]) {
        return Raw::NotModelled;
    }
    // Only the printing merge reads; without `-p` it writes the first file,
    // and its own review decides it.
    if operation == "merge-file" && !super::git_merge_file_read::is_read_only(&remaining[1..]) {
        return Raw::NotModelled;
    }
    // Only the `--write-tree` check of two commits is a read; its own
    // grammar refuses the rest.
    if operation == "merge-tree" && !super::git_merge_tree_read::read_form(&remaining[1..]) {
        return Raw::NotModelled;
    }
    // A plain configuration write is no read; its own proof decides it.
    if operation == "config"
        && super::git_config_reads::writes::plain_write(&remaining[1..]).is_some()
    {
        return Raw::NotModelled;
    }
    let pager_operation = pager_operation.unwrap_or(operation).to_owned();
    // The memo key has no field of its own for which pager this proof uses,
    // so the operation rides with the executable. A real executable has no NUL.
    let key = (
        format!("{executable}\0{pager_operation}"),
        arguments.to_vec(),
        context.home_dir.map(str::to_owned),
        context.cwd.map(str::to_owned),
        stdout_piped,
    );
    // Every other operation reaches this probe because nothing else proves
    // it, so a probe that cannot answer leaves it unproven and it keeps its
    // review. `rev-parse` and `ls-files` are plumbing already proven as exact
    // safe reads without this probe; they run it only to settle what a later
    // read in the same chain depends on. Collapsing an unanswerable probe
    // into a refusal for those two would withdraw a proof they already hold,
    // so it leaves that proof standing and settles nothing instead.
    let keeps_its_own_proof = matches!(operation, "rev-parse" | "ls-files");
    // Whether the probe got an answer out of the configuration, which is what
    // tells its two refusals apart. A real executable has no NUL, so this key
    // cannot collide with the probe's own.
    let configuration_key = (
        format!("{executable}\0{pager_operation}\0configuration"),
        arguments.to_vec(),
        context.home_dir.map(str::to_owned),
        context.cwd.map(str::to_owned),
        stdout_piped,
    );
    let read_configuration = std::cell::Cell::new(false);
    let answer = super::git_probe::memoized(key, || {
        let answer = probe(
            executable,
            arguments,
            remaining,
            Paging {
                operation: &pager_operation,
                stdout_piped,
                read_configuration: &read_configuration,
            },
            context,
            deadline,
            execution_environment,
        );
        // Recorded beside the probe's own answer so a later proof served from
        // the memo still knows which of the two refusals this was.
        super::git_probe::memoized(configuration_key.clone(), || Some(read_configuration.get()));
        answer
    });
    let read_configuration =
        read_configuration.get() || super::git_probe::proven(&configuration_key);
    match answer {
        Some(proven) => Raw::Answered(proven),
        None if keeps_its_own_proof => Raw::NotModelled,
        None if read_configuration => Raw::Unproven,
        None => Raw::Unanswered,
    }
}

/// A printing `git stash` form, proved as the read Git runs for it. `list`
/// runs `git log -g refs/stash` and `show` prints the entry's diff, so each is
/// held to that read's configuration proof twice: once under `pager.stash`,
/// which decides whether the stash command pages at all, and once under the
/// inner read's own pager key, which Git consults where `pager.stash` left
/// the choice open. Every other stash spelling moves work and stays reviewed.
fn stash_execution_free(
    executable: &str,
    arguments: &[String],
    remaining: &[String],
    context: super::PathContext<'_>,
    deadline: Option<Instant>,
    execution_environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
    stdout_piped: bool,
) -> Option<bool> {
    let rest: Vec<&str> = remaining[1..].iter().map(String::as_str).collect();
    let inner: Vec<&str> = match rest.split_first() {
        Some((&"list", options)) if super::git_stash_reads::list(options) => {
            vec!["log", "-g", "--first-parent", "refs/stash"]
        }
        // The options are the diff options `show` passes through; the entry
        // name is not a diff argument.
        Some((&"show", options)) if super::git_stash_reads::show(options) => {
            std::iter::once("diff")
                .chain(options.iter().copied().filter(|word| word.starts_with('-')))
                .collect()
        }
        _ => return None,
    };
    let leading = &arguments[..arguments.len().checked_sub(remaining.len())?];
    let translated: Vec<String> = leading
        .iter()
        .cloned()
        .chain(inner.into_iter().map(str::to_owned))
        .collect();
    let prove = |pager: Option<&str>| {
        execution_free_paging(
            executable,
            &translated,
            pager,
            context,
            deadline,
            execution_environment,
            stdout_piped,
        )
    };
    Some(prove(Some("stash"))? && prove(None)?)
}

/// How the read would page: the configuration key the pager is proved under,
/// and whether the caller already sends stdout down a pipe, which leaves Git
/// no terminal to page to. `read_configuration` carries the proof's answer
/// back out: the probe sets it once the effective configuration is in hand,
/// which is what tells its two refusals apart.
struct Paging<'a> {
    operation: &'a str,
    stdout_piped: bool,
    read_configuration: &'a std::cell::Cell<bool>,
}

fn probe(
    executable: &str,
    arguments: &[String],
    remaining: &[String],
    paging: Paging<'_>,
    context: super::PathContext<'_>,
    deadline: Option<Instant>,
    execution_environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
) -> Option<bool> {
    let Paging {
        operation: pager_operation,
        stdout_piped,
        read_configuration,
    } = paging;
    let operation = remaining.first()?.as_str();
    // `git notes show` execs `git show <note>`. A note is a blob when Git
    // wrote it, but a notes tree names whatever object it was built with, so a
    // commit there is rendered with the patch, diff driver and signature
    // settings of `git show`. A listing prints names and object ids only.
    let rendering =
        if operation == "notes" && super::git_side_record_reads::shows_a_note(&remaining[1..]) {
            "show"
        } else {
            operation
        };
    // Configuration plus root, path and attribute inspection share this budget.
    // The caller's overall deadline remains the upper bound.
    let deadline = super::git_probe::probe_deadline(deadline);
    if Instant::now() >= deadline {
        return None;
    }
    let declared_home = Path::new(context.home_dir?);
    let declared_cwd = Path::new(context.cwd?);
    if !declared_home.is_absolute() || !declared_cwd.is_absolute() {
        return None;
    }
    let home = fs::canonicalize(declared_home).ok()?;
    let cwd = fs::canonicalize(declared_cwd).ok()?;
    let raw_leading = &arguments[..arguments.len().checked_sub(remaining.len())?];
    if raw_leading
        .windows(2)
        .any(|pair| pair[0] == "-C" && pair[1].starts_with('~'))
    {
        let shell_home = execution_environment
            .and_then(|context| context.home.as_deref())
            .map(Path::new)
            .unwrap_or(declared_home);
        if fs::canonicalize(shell_home).ok().as_deref() != Some(home.as_path()) {
            return None;
        }
    }
    let leading = expand_home_targets(raw_leading, declared_home);
    if !home.is_dir() || !cwd.is_dir() || !clean_environment(execution_environment, &home, &cwd) {
        return None;
    }
    let binary = trusted_command(executable, &home, &cwd, execution_environment)?;
    let mut command = Command::new(&binary);
    command.env_clear();
    #[cfg(windows)]
    for key in ["SYSTEMROOT", "WINDIR"] {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    if let Some(directory) =
        execution_environment.and_then(|context| context.xdg_config_home.as_deref())
    {
        command.env("XDG_CONFIG_HOME", directory);
    } else if execution_environment.is_none() {
        if let Some(directory) = std::env::var_os("XDG_CONFIG_HOME") {
            command.env("XDG_CONFIG_HOME", directory);
        }
    }
    if execution_environment.is_some_and(|context| context.git_config_no_system) {
        command.env("GIT_CONFIG_NOSYSTEM", "1");
    }
    let git_home = execution_environment
        .and_then(|context| context.home.as_deref())
        .map(Path::new)
        // Git for Windows must see the original home spelling, not the
        // extended-length prefix produced by std::fs::canonicalize.
        .unwrap_or(declared_home);
    command
        .args(&leading)
        // Git for Windows rejects the `\\?\` prefix from canonicalize.
        // The declared cwd is the path the agent process would use.
        .current_dir(declared_cwd)
        .env("HOME", git_home)
        .env("USERPROFILE", git_home);
    let mut query = super::git_probe::copy_command(&command)?;
    // Only a merge-tree check starts a merge driver, so only its probe asks
    // for them: a driver record elsewhere must not hold an unrelated read.
    let pattern = if operation == "merge-tree" {
        concat!(
            "^(core\\.fsmonitor|core\\.excludesfile|core\\.attributesfile|core\\.pager|pager\\..*|diff\\.external|diff\\..*\\.(command|textconv)|filter\\..*\\.(process|clean|smudge)|fsck\\.skiplist|log\\.showsignature|gpg\\.program|gpg\\..*\\.program|format\\.pretty|pretty\\..*|grep\\.fallbacktonoindex|extensions\\.partialclone|remote\\..*\\.promisor",
            "|merge\\..*\\.driver|merge\\.renormalize)$"
        )
    } else {
        "^(core\\.fsmonitor|core\\.excludesfile|core\\.attributesfile|core\\.pager|pager\\..*|diff\\.external|diff\\..*\\.(command|textconv)|filter\\..*\\.(process|clean|smudge)|fsck\\.skiplist|log\\.showsignature|gpg\\.program|gpg\\..*\\.program|format\\.pretty|pretty\\..*|grep\\.fallbacktonoindex|extensions\\.partialclone|remote\\..*\\.promisor)$"
    };
    let bounded = super::git_probe::output_bounded(
        query.args(["--no-pager", "config", "--null", "--get-regexp", pattern]),
        deadline,
        CONFIG_LIMIT,
    );
    let (status, output) = match bounded {
        super::git_probe::Bounded::Completed(status, output) => (status, output),
        // Git read the configuration without trouble and simply wrote more
        // than this probe reads. That is not an unasked question: a helper
        // can be set beside enough padding to push the reply over the bound,
        // so the refusal has to stand on what the configuration holds rather
        // than become one an explicit allow settles.
        super::git_probe::Bounded::Overflow => {
            read_configuration.set(true);
            return None;
        }
        super::git_probe::Bounded::Failed => return None,
    };
    if !(status.success() || status.code() == Some(1) && output.is_empty()) {
        return None;
    }
    // The configuration is in hand from here. Every refusal below rests on
    // what the probe read or on a check it could not finish against what it
    // read, not on a question it never asked.
    read_configuration.set(true);
    // Git spells configuration keys in ASCII, so a value whose bytes are not
    // text never hides the key it belongs to. Reading the reply lossily keeps
    // every helper key in view: a helper whose value did not decode is read
    // as a helper that was found, not as a question the probe never asked.
    // Refusing the whole reply here instead would turn one undecodable value
    // anywhere in the configuration into an unanswered probe, which an
    // explicit allow settles -- and a monitor or pager beside it would run.
    //
    // A key is different. Two subsection names that differ only in bytes that
    // do not decode read as one key once the reply is decoded, so an empty
    // value under the second would hide a helper set under the first. Git's
    // own key match leaves such a key out of the reply under a UTF-8 locale,
    // so this stands for the hosts whose locale lets it through. A key
    // written with no value carries Git's implicit true, which the reply
    // spells by leaving the value off the record. Neither is a question the
    // probe never asked, so both are read as a helper that was found.
    let records = output.split(|byte| *byte == 0);
    for record in records.filter(|record| !record.is_empty()) {
        let Some(separator) = record.iter().position(|byte| *byte == b'\n') else {
            return Some(false);
        };
        if std::str::from_utf8(&record[..separator]).is_err() {
            return Some(false);
        }
    }
    let output = String::from_utf8_lossy(&output);
    let output: &str = &output;
    let options = remaining
        .iter()
        .skip(1)
        .take_while(|value| value.as_str() != "--");
    // Deliberately conservative: an explicit signature request is read as
    // one even if a later --no-show-signature would disable it. It starts the
    // configured verification program, so it is cleared only below, once the
    // program is shown to be one the user chose.
    let verifies = super::git_history_reads::verifies_signatures(rendering);
    let mut signature_requested = matches!(rendering, "verify-commit" | "verify-tag")
        || options.clone().any(|value| {
            value.as_str() == "--show-signature" || (verifies && value.contains("%G"))
        });
    if options.clone().any(|value| {
        value.starts_with("--remerge-diff")
            || value == "--diff-merges=remerge"
            || value == "--submodule=diff"
    }) {
        return Some(false);
    }
    let no_external = options
        .clone()
        .filter_map(|value| match value.as_str() {
            "--no-ext-diff" => Some(true),
            "--ext-diff" => Some(false),
            _ => None,
        })
        .last()
        == Some(true);
    let no_textconv = options
        .clone()
        .filter_map(|value| match value.as_str() {
            "--no-textconv" => Some(true),
            "--textconv" => Some(false),
            _ => None,
        })
        .last()
        == Some(true);
    let option_flags = options
        .clone()
        .map(String::as_str)
        .filter(|value| value.starts_with('-'))
        .collect::<Vec<_>>();
    // `range-diff` reads each range through an inner `git log -p` it builds
    // itself and passes neither of its own switches down to that child, so a
    // configured `diff.<driver>.textconv` still runs with `--no-textconv` on
    // the command line. For that one rendering the switch proves nothing and
    // only `may_run` decides.
    let textconv_runs =
        (!no_textconv || rendering == "range-diff") && textconv::may_run(rendering, &option_flags);
    // An external driver renders a diff, so only a read that renders one can
    // start it. A tag listing, a clean preview, a ref listing or an ignore
    // check prints names, and a configured driver leaves all of them alone.
    let renders_diff = matches!(
        rendering,
        "diff"
            | "diff-files"
            | "diff-index"
            | "diff-tree"
            | "log"
            | "whatchanged"
            | "range-diff"
            | "show"
            | "reflog"
            | "stash"
    );
    let mut effective = std::collections::BTreeMap::new();
    for record in output.split('\0').filter(|record| !record.is_empty()) {
        let (key, value) = record.split_once('\n')?;
        // Git reads the skip list named by every file it loads, so a later
        // empty value does not take back the file an earlier one named: the
        // check still opens it and can quote a line of it back. Every other
        // setting here is decided by the last value, the way Git's own
        // lookup reads it.
        if key == "fsck.skiplist" && value.is_empty() {
            effective.entry(key).or_insert(value);
            continue;
        }
        effective.insert(key, value);
    }
    let pager_key = format!("pager.{pager_operation}");
    let pager_setting = effective.get(pager_key.as_str()).copied();
    // Like status, hash-object pages only when its own pager.* key says so;
    // config pages by default only for its listing forms.
    let pages_by_default = match operation {
        // `clean` prints its preview, and `apply` its check report, without
        // a pager. `rev-parse`, `ls-files` and the two index comparisons are
        // plumbing: Git starts no pager for any of them, so only their own
        // `pager.*` key can ask for one.
        "status" | "hash-object" | "merge-base" | "ls-tree" | "cat-file" | "show-ref"
        | "for-each-ref" | "rev-list" | "describe" | "clean" | "apply" | "merge-file"
        | "merge-tree" | "count-objects" | "check-attr" | "fsck" | "sparse-checkout"
        | "submodule" | "rev-parse" | "ls-files" | "diff-index" | "diff-files" | "name-rev"
        | "show-branch" | "check-ref-format" | "symbolic-ref" | "var" | "patch-id"
        | "stripspace" | "check-mailmap" | "interpret-trailers" | "verify-commit"
        | "verify-tag" => false,
        "config" => super::git_config_reads::pages_by_default(&remaining[1..]),
        _ => true,
    };
    let configured_pager = pager_setting.or_else(|| {
        pages_by_default
            .then(|| effective.get("core.pager").copied())
            .flatten()
    });
    let environment_pager = pager::environment_pager_disabled(execution_environment);
    let git_pager_disabled = pager::git_pager_disabled(execution_environment);
    let no_pager = stdout_piped
        || leading
            .iter()
            .any(|argument| matches!(argument.as_str(), "-P" | "--no-pager"));
    let configured_paging =
        !no_pager && configured_pager.map_or(pages_by_default, |value| !disabled_boolean(value));
    let configured_pager_is_cat = configured_pager.is_some_and(|value| value == "cat");
    let paging = configured_paging
        && !configured_pager_is_cat
        && !environment_pager.is_some_and(|disabled| disabled);
    if paging && environment_pager == Some(false) {
        return Some(false);
    }
    // Attribute and index inspection must not trigger lazy partial-clone fetch.
    if effective.iter().any(|(key, value)| {
        (*key == "extensions.partialclone" && !value.is_empty())
            || (key.starts_with("remote.")
                && key.ends_with(".promisor")
                && !disabled_boolean(value))
    }) {
        return Some(false);
    }
    // hash-object cleans only its named files, and only without --no-filters.
    let hashed = (operation == "hash-object")
        .then(|| super::git_hash_object::read_operands(&remaining[1..]))
        .flatten()
        .filter(|_| !super::git_hash_object::filters_disabled(&remaining[1..]));
    let filtered = matches!(operation, "status" | "diff-files")
        || (operation == "apply" && remaining[1..].iter().any(|arg| arg == "--check"))
        || (matches!(operation, "diff" | "diff-index")
            && filters::reads_working_tree(operation, &remaining[1..]))
        || super::git_history_reads::cleans_working_tree(operation, &remaining[1..])
        || hashed.is_some();
    let has_filters = filtered
        && effective
            .iter()
            .any(|(key, value)| key.starts_with("filter.") && !value.is_empty());
    // The filter proof waits on Git several times over, and none of the
    // repository checks at the end depend on what it finds. A monitor is
    // switched off and no missing object is fetched, as established above.
    let ahead =
        has_filters.then(|| super::git_probe::ahead::ask(&command, operation, remaining, deadline));
    let filters_unused = !has_filters
        || filters::unused(
            &binary,
            &leading,
            declared_cwd,
            git_home,
            execution_environment,
            deadline,
            hashed.as_deref().unwrap_or_default(),
            match operation {
                "status" => filters::Scope::Status,
                "apply" => filters::Scope::Patch,
                _ => filters::Scope::Ordinary,
            },
            diff_tracked::tracked_only(operation, &remaining[1..]).as_deref(),
        )?;
    drop(ahead);
    // A child told to page with no program of its own reads `core.pager`
    // itself, so the setting is read before the loop takes the map.
    let core_pager = effective
        .get("core.pager")
        .copied()
        .filter(|pager| !pager.is_empty() && *pager != "cat");
    for (key, value) in effective {
        let disabled = disabled_boolean(value);
        let unsafe_value = match key {
            "extensions.partialclone" => !value.is_empty(),
            key if key.starts_with("remote.") && key.ends_with(".promisor") => !disabled,
            // Reading the index can start the monitor; grep reads it too, a
            // clean preview refreshes the index before it walks the untracked
            // tree, and a patch check refreshes it before it reads the files
            // the patch names. A scripted index comparison loads the index
            // whether or not `--cached` keeps the working tree out of it.
            "core.fsmonitor" => {
                (matches!(
                    operation,
                    "status"
                        | "diff"
                        | "diff-files"
                        | "diff-index"
                        | "grep"
                        | "clean"
                        | "apply"
                        | "submodule"
                ) || super::git_listing_reads::reads_index(operation, &remaining[1..])
                    || super::git_history_reads::cleans_working_tree(operation, &remaining[1..]))
                    && !disabled
            }
            // A verbose ignore check prints the rule that matched and the file
            // it came from. The repository's own ignore files are part of the
            // checkout, but a configured excludes file names anything, so the
            // check keeps its review unless the setting names the repository's
            // own exclude file or a per-user ignore list.
            "core.excludesfile" => {
                !value.is_empty()
                    && !super::git_excludes_file::names_an_ignore_list(value, git_home)
                    && super::git_listing_reads::prints_rule_source(operation, &remaining[1..])
            }
            // An attribute check prints the attribute names and values of
            // every rule that matches the paths it was given, and a configured
            // attributes file names anything. Git splits each of its lines on
            // whitespace and reads the first word as a pattern and the rest as
            // attributes, so a file of credentials becomes attributes the
            // check prints. The check keeps its review until someone reads
            // that setting.
            "core.attributesfile" => !value.is_empty() && operation == "check-attr",
            "core.pager" => {
                configured_paging
                    && !git_pager_disabled
                    && pager_setting.is_none_or(enabled_boolean)
                    && !value.is_empty()
                    && value != "cat"
            }
            key if key.starts_with("pager.") => {
                let own = key == pager_key;
                // Git runs `commit-graph verify`, `refs verify` and
                // `multi-pack-index verify` from inside `fsck`, and each child
                // reads its own `pager.<command>` key. None of them pages by
                // default, so only one of those keys starts a program there --
                // but when one does, the program runs from a read that
                // `pager.fsck` alone proved quiet. A child the key enables
                // reads the rest of Git's pager chain for itself, `core.pager`
                // included. Measured on Git 2.53.
                let fsck_child = operation == "fsck"
                    && matches!(
                        key,
                        "pager.commit-graph" | "pager.refs" | "pager.multi-pack-index"
                    );
                (own || fsck_child)
                    && !git_pager_disabled
                    && !disabled
                    && !value.is_empty()
                    && value != "cat"
                    && if own {
                        if enabled_boolean(value) {
                            paging
                        } else {
                            configured_paging
                        }
                    } else if enabled_boolean(value) {
                        // A child told to page with no program of its own
                        // reads `core.pager` itself, and only falls back to
                        // `$PAGER` or Git's default when that setting is
                        // absent. The parent's own key proved nothing about
                        // either, so both decide whether a program runs.
                        !no_pager
                            && (core_pager.is_some()
                                || !environment_pager.is_some_and(|disabled| disabled))
                    } else {
                        // A program named by the key itself overrides the
                        // environment, exactly as the parent's own key does.
                        !no_pager
                    }
            }
            "diff.external" => renders_diff && !no_external && !value.is_empty(),
            key if key.starts_with("diff.") && key.ends_with(".command") => {
                renders_diff && !no_external && !value.is_empty()
            }
            // Every Git for Windows install sets `diff.astextplain.textconv`
            // to its own `astextplain` script in the system configuration.
            // That script converts documents to text and is found on the same
            // search path as Git itself, which this proof already trusts, so
            // that exact pair is the installer's and not a program a
            // repository chose. Any other driver, or another value for this
            // one, still keeps the review.
            key if key.starts_with("diff.") && key.ends_with(".textconv") => {
                textconv_runs
                    && !value.is_empty()
                    && !(cfg!(windows)
                        && key == "diff.astextplain.textconv"
                        && value == "astextplain")
            }
            key if key.starts_with("filter.") => filtered && !value.is_empty() && !filters_unused,
            // `merge.renormalize` makes a merge run each blob it merges
            // through the configured clean and smudge filters, such as the
            // Git LFS filter most machines define globally. Without it a
            // merge-tree check starts no filter, so only an enabled (or
            // unreadable) setting keeps the check's review.
            "merge.renormalize" => operation == "merge-tree" && !disabled,
            "format.pretty" => {
                signature_requested |= verifies && value.contains("%G");
                false
            }
            key if key.starts_with("pretty.") => {
                signature_requested |= verifies && value.contains("%G");
                false
            }
            "log.showsignature" => {
                signature_requested |= verifies && !disabled;
                false
            }
            // A configured skip list names a file of object names Git reads
            // before it checks anything, and a line of that file that is not
            // an object name is quoted back in the diagnostic Git prints.
            // A check that reads an arbitrary file and can echo a line of it
            // keeps its review until someone reads that setting; an absent
            // one leaves the check where it was.
            "fsck.skiplist" => operation == "fsck" && !value.is_empty(),
            // Outside a repository grep would search every file under cwd.
            "grep.fallbacktonoindex" => operation == "grep" && !disabled,
            // A `.gitattributes` rule can select a configured merge driver,
            // which a merge-tree check starts for each path it merges. Only
            // Git's built-in drivers, and one that keeps the current side,
            // run in a proven check.
            key if key.starts_with("merge.") && key.ends_with(".driver") => {
                operation == "merge-tree"
                    && !value.is_empty()
                    && !(super::git_merge_driver::keeps_the_current_side(value)
                        && super::git_merge_driver::system_true(&home, &cwd, execution_environment))
            }
            // A configured verification program (a very common developer
            // setting) runs only when signature verification is requested:
            // --show-signature, log.showSignature, %G placeholders in the
            // command line, format.pretty or any pretty.* alias, for the
            // reflog walk as much as for `log` and `show`. Each of those
            // marks the read above, and the read is cleared below only when
            // every program it could start is one the user chose. A bare
            // gpg.* definition cannot execute for the remaining reads.
            key if key.starts_with("gpg.") => false,
            _ => return None,
        };
        if unsafe_value {
            return Some(false);
        }
    }
    if signature_requested
        && !super::git_signature_helper::user_chosen(
            &command,
            &home,
            &cwd,
            execution_environment,
            deadline,
        )
    {
        return Some(false);
    }
    if operation == "config" {
        return super::git_config_reads::credential_free(&command, &remaining[1..], deadline);
    }
    if operation == "bisect" && !super::git_probe::bisect_log_inert(&command, deadline)? {
        return Some(false);
    }
    if !super::git_probe::repository_inert(&command, operation, remaining, deadline)? {
        return Some(false);
    }
    Some(true)
}

/// The switches that change how Git reads a pathspec. The probe spells its
/// own index query as `:/`, the magic naming the repository root, so a probe
/// that inherited `--literal-pathspecs` from the agent's command would read
/// that word as a literal path, match no entry under it and report a
/// repository holding no gitlinks. Only `--literal-pathspecs` reaches a
/// routed read today; the other three are refused with the rest of the
/// unrecognised spellings. The family is dropped together so widening that
/// admission cannot reopen the hole, and none of them names the
/// configuration, hook path or index the probe asks about.
const PATHSPEC_MAGIC: [&str; 4] = [
    "--literal-pathspecs",
    "--glob-pathspecs",
    "--noglob-pathspecs",
    "--icase-pathspecs",
];

/// The probe runs Git without a shell, so a `-C ~/repo` target the shell
/// would expand must be expanded here or the probe inspects nothing.
fn expand_home_targets(leading: &[String], home: &Path) -> Vec<String> {
    let mut expanded = Vec::with_capacity(leading.len());
    let mut directory_next = false;
    for argument in leading {
        if PATHSPEC_MAGIC.contains(&argument.as_str()) {
            directory_next = false;
            continue;
        }
        let value = if directory_next {
            match argument.strip_prefix('~') {
                Some("") => home.to_string_lossy().into_owned(),
                Some(rest) if rest.starts_with('/') => {
                    format!("{}{rest}", home.to_string_lossy())
                }
                _ => argument.clone(),
            }
        } else {
            argument.clone()
        };
        directory_next = argument == "-C";
        expanded.push(value);
    }
    expanded
}

pub(super) fn disabled_boolean(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "0" | "false" | "no" | "off"
    )
}

pub(super) fn enabled_boolean(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "true" | "yes" | "on" | "1"
    )
}

#[cfg(all(test, unix))]
#[path = "git_config_home_tests.rs"]
mod home_tests;

#[cfg(all(test, unix))]
#[path = "git_config_probe_refusal_tests.rs"]
mod probe_refusal_tests;
