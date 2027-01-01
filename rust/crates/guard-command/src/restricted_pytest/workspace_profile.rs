//! Seatbelt composition for `workspace-contained-v1`, kept apart from
//! `compose_macos_profile`, which the read-only runs and pytest use.
use super::super::workspace_grant::{GrantRules, TCP_BIND_ONLY};
use super::*;
use crate::harness_config_names::{
    GITHUB_AGENT_DIRECTORIES, HARNESS_CONFIG_FILES, HARNESS_DIRECTORIES, HARNESS_INSTRUCTION_FILES,
};
use crate::host_trigger_catalog;
use crate::pretool::post_merge_hook::{
    refused_by_name, refused_nested, shared_hooks, unservable_hooks, SharedHooks,
};
use crate::restricted_pytest::git_folders;

#[path = "workspace_profile_control.rs"]
mod control;
pub use control::{carries_server_setting, server_setting};
use control::{guard_home_paths, port_rules};
#[path = "workspace_profile_git_seal.rs"]
mod git_seal;
#[path = "workspace_profile_links.rs"]
pub(in crate::restricted_pytest) mod links;

/// Absolute names a sandboxed command must never execute; mirrors the
/// classifier's privilege exclusion so a shell cannot reach them by name.
const PRIVILEGE_NAMES: &[&str] = &[
    "sudo",
    "doas",
    "su",
    "login",
    "chmod",
    "chown",
    "chgrp",
    "chflags",
    "xattr",
    "setfacl",
    "launchctl",
    "crontab",
    "at",
    "security",
    "osascript",
    "open",
    "defaults",
    "dscl",
    "spctl",
    "csrutil",
    "kill",
    "killall",
    "pkill",
];

/// The privileged names, under each system directory that holds them. A
/// profile that grants exec over a directory rather than a list of binaries
/// denies these back out, so widening the grant never widens privilege.
pub(super) fn privileged_executables() -> Vec<PathBuf> {
    ["/usr/bin", "/bin", "/usr/sbin", "/sbin"]
        .iter()
        .flat_map(|dir| {
            PRIVILEGE_NAMES
                .iter()
                .map(move |name| Path::new(dir).join(name))
        })
        .collect()
}

/// The libinfo endpoint Apple's own `system.sb` grants for user and group
/// lookups. Credential, keychain and directory-administration services stay
/// unreachable.
pub(super) const USER_DATABASE_SERVICE: &str = "com.apple.system.opendirectoryd.libinfo";
/// Python `multiprocessing` names each lock, event and queue semaphore `/mp-`
/// and eight random characters, and a test suite using a pool or a queue
/// fails at once without them. macOS keeps named semaphores machine-wide and
/// the sandbox cannot tell which run created one, so the grant covers every
/// same-user semaphore under that prefix, including another program's whose
/// name the run already knows. Python's random suffix makes such a name hard
/// to guess, and a semaphore carries no data: the worst a run can do with one
/// is take or release another program's lock. Every other semaphore name and
/// all shared memory segments, which carry data, stay denied.
pub(super) const PYTHON_SEMAPHORES: &str = "(allow ipc-posix-sem (ipc-posix-name-prefix \"/mp-\"))";
/// Root-level links (`/var` -> `/private/var`) that system tools name.
/// xcode-select reads `/var/select/developer_dir`; without metadata on the
/// link it fails with EPERM instead of falling back to its default.
const ROOT_LINKS: &[&str] = &["/etc", "/tmp", "/var"];
/// Configuration the granted toolchains read at startup: the developer
/// directory link, Xcode's license acceptance, Homebrew Git's system
/// config (which the classifier already evaluates for write denials), and
/// the OpenSSL config and CA bundles. Node and LibreSSL tools exit with an
/// OpenSSL configuration error when they cannot open their config.
const TOOLCHAIN_FILES: &[&str] = &[
    "/private/var/select/developer_dir",
    "/private/var/db/xcode_select_link",
    "/Library/Preferences/com.apple.dt.Xcode.plist",
    "/opt/homebrew/etc/gitconfig",
    "/usr/local/etc/gitconfig",
    "/opt/homebrew/etc/openssl@3/openssl.cnf",
    "/opt/homebrew/etc/openssl@3/cert.pem",
    "/opt/homebrew/etc/ca-certificates/cert.pem",
    "/usr/local/etc/openssl@3/openssl.cnf",
    "/usr/local/etc/openssl@3/cert.pem",
    "/usr/local/etc/ca-certificates/cert.pem",
    "/private/etc/ssl/openssl.cnf",
    "/private/etc/ssl/cert.pem",
    "/System/Library/OpenSSL/openssl.cnf",
];

pub(in crate::restricted_pytest) fn invalid() -> RestrictedPytestError {
    RestrictedPytestError::new(
        PYTEST_INVALID_COMMAND_REASON_CODE,
        "Invalid workspace sandbox request.",
    )
}

/// Case-insensitive regex for a literal. Specials become one-character
/// classes, so no backslash semantics are involved; the volume may be
/// case-insensitive, so letters match both cases.
pub(in crate::restricted_pytest) fn ci(value: &str) -> Result<String, RestrictedPytestError> {
    let mut result = String::new();
    for c in value.chars() {
        match c {
            // `[^]` would open a negated class, so `^` is rejected outright.
            '\\' | '\n' | '\r' | '\0' | '^' => return Err(invalid()),
            c if c.is_ascii_alphabetic() => result.push_str(&format!(
                "[{}{}]",
                c.to_ascii_lowercase(),
                c.to_ascii_uppercase()
            )),
            '.' | '+' | '*' | '?' | '(' | ')' | '{' | '}' | '|' | '$' | '[' => {
                result.push('[');
                result.push(c);
                result.push(']');
            }
            ']' => result.push_str("[]]"),
            c => result.push(c),
        }
    }
    Ok(result)
}

fn alternatives(names: &[&str]) -> Result<String, RestrictedPytestError> {
    Ok(names
        .iter()
        .map(|name| ci(name))
        .collect::<Result<Vec<_>, _>>()?
        .join("|"))
}

/// Git execution configuration at any depth, so nested repositories are
/// covered. The trailing `?$` also denies creating, renaming or deleting the
/// `.git` entry itself, which blocks gitfile redirects and directory swaps.
pub(crate) fn git_exec_pattern(workspace: &Path) -> Result<String, RestrictedPytestError> {
    let root = ci(&workspace.to_string_lossy())?;
    let git = ci(".git")?;
    let entries = alternatives(&catalog(host_trigger_catalog::git_directory_entries())?)?;
    Ok(format!("^{root}/(.*/)?{git}(/({entries})(/.*)?)?$"))
}

/// Names from the host-trigger catalog. A catalog that did not parse, or a
/// surface list that came back empty, refuses the profile instead of
/// compiling one without its host-trigger denials.
fn catalog(names: Option<Vec<&'static str>>) -> Result<Vec<&'static str>, RestrictedPytestError> {
    names.filter(|names| !names.is_empty()).ok_or_else(invalid)
}

/// Any `post-merge` or `post-checkout` program below the workspace's own folder.
pub(super) fn withheld_hook_pattern(workspace: &Path) -> Result<String, RestrictedPytestError> {
    Ok(format!(
        "^{}/.+/({}|{})$",
        ci(&workspace.to_string_lossy())?,
        ci("post-merge")?,
        ci("post-checkout")?
    ))
}

/// The gating hooks the rules for withheld ones would also refuse, to be
/// reopened. A repository where that cannot be done safely gets no box: Git
/// would skip its gating hook without a word.
fn reopened_hooks(
    workspace: &Path,
    nested: &std::collections::BTreeSet<PathBuf>,
) -> Result<Vec<PathBuf>, RestrictedPytestError> {
    let mut reopened = std::collections::BTreeSet::new();
    let refused = refused_by_name(workspace);
    for repository in std::iter::once(workspace).chain(nested.iter().map(PathBuf::as_path)) {
        match shared_hooks(repository, workspace, &refused) {
            SharedHooks::Reopen(hooks) => reopened.extend(hooks),
            SharedHooks::Unservable => return Err(unservable_hooks()),
        }
    }
    Ok(reopened.into_iter().collect())
}

/// A file named `HEAD` lets a later host Git take its directory for a bare
/// repository and load the `config` beside it, so none may be planted.
pub(crate) fn bare_head_pattern(root: &Path) -> Result<String, RestrictedPytestError> {
    Ok(format!(
        "^{}/(.*/)?{}$",
        ci(&root.to_string_lossy())?,
        ci("HEAD")?
    ))
}

/// Git keeps a `HEAD` in `.git/logs` (the reflog) and in each remote under
/// `.git/(logs/)?refs/remotes`. Adding `objects`, `commondir` or `config`
/// directly beside one would complete a bare repository there, so none may be
/// written. Deeper paths are ordinary refs, such as a branch named `fix/config`.
pub(crate) fn ref_store_repository_pattern(root: &Path) -> Result<String, RestrictedPytestError> {
    let config = format!("{}({}|{})?", ci("config")?, ci(".worktree")?, ci(".lock")?);
    let names = format!(
        "({config}|{}|{}|{})(/.*)?",
        ci("objects")?,
        ci("commondir")?,
        ci("gitdir")?
    );
    let (logs, refs, remotes) = (ci("logs")?, ci("refs")?, ci("remotes")?);
    Ok(format!(
        "^{}/(.*/)?{}/({logs}|({logs}/)?{refs}/{remotes}/[^/]+)/{names}$",
        ci(&root.to_string_lossy())?,
        ci(".git")?,
    ))
}

/// The directories under `.git` that hold such a `HEAD`, and those between
/// them and `.git`. Seatbelt checks only the paths an operation names, so
/// renaming one would carry its `HEAD` past `bare_head_pattern`. Denying
/// unlink still lets Git create them.
pub(super) fn head_carrier_pattern(root: &Path) -> Result<String, RestrictedPytestError> {
    let (logs, refs, remotes) = (ci("logs")?, ci("refs")?, ci("remotes")?);
    Ok(format!(
        "^{}/(.*/)?{}/({logs}(/{refs}(/{remotes}(/[^/]+)?)?)?|{refs}(/{remotes}(/[^/]+)?)?)$",
        ci(&root.to_string_lossy())?,
        ci(".git")?,
    ))
}

/// The host-trigger catalog's workspace surfaces (other version-control
/// metadata, editor and devcontainer settings, attribute files), and every
/// harness directory (plugins, hooks, settings, MCP and instruction files a
/// harness loads on its next start), at any depth.
pub(crate) fn protected_patterns(workspace: &Path) -> Result<Vec<String>, RestrictedPytestError> {
    let root = ci(&workspace.to_string_lossy())?;
    let directories: Vec<&str> = catalog(host_trigger_catalog::workspace_directories())?
        .into_iter()
        .chain(HARNESS_DIRECTORIES.iter().copied())
        .collect();
    let files: Vec<&str> = catalog(host_trigger_catalog::workspace_files())?
        .into_iter()
        .chain(HARNESS_CONFIG_FILES.iter().copied())
        .chain(HARNESS_INSTRUCTION_FILES.iter().copied())
        .collect();
    let prefix = format!("^{root}/(.*/)?");
    let mut patterns = bounded(&prefix, &directories, "(/.*)?$")?;
    patterns.extend(bounded(&prefix, &files, "$")?);
    patterns.extend(bounded(
        &format!("{prefix}{}/", ci(".github")?),
        GITHUB_AGENT_DIRECTORIES,
        "(/.*)?$",
    )?);
    patterns.push(format!("{prefix}{}(/.*)?$", ci(".github/workflows")?));
    Ok(patterns)
}

/// Seatbelt rejects the whole profile when one string literal reaches about
/// 1,023 bytes, so long name lists are spread over as many rules as needed.
const SEATBELT_PATTERN_BUDGET: usize = 900;

/// Bytes `value` takes inside a Seatbelt string literal, after escaping.
fn quoted_len(value: &str) -> usize {
    value.len()
        + value
            .bytes()
            .filter(|byte| matches!(byte, b'\\' | b'"' | b'\n' | b'\r'))
            .count()
}

pub(in crate::restricted_pytest) fn bounded(
    prefix: &str,
    names: &[&str],
    suffix: &str,
) -> Result<Vec<String>, RestrictedPytestError> {
    let mut patterns = Vec::new();
    let mut group: Vec<String> = Vec::new();
    let empty = quoted_len(prefix) + quoted_len(suffix) + 2;
    let mut length = empty;
    for name in names {
        let name = ci(name)?;
        let size = quoted_len(&name);
        if !group.is_empty() && length + 1 + size > SEATBELT_PATTERN_BUDGET {
            patterns.push(format!("{prefix}({}){suffix}", group.join("|")));
            group.clear();
            length = empty;
        }
        // A name that does not fit in an empty group cannot be split further.
        if length + size > SEATBELT_PATTERN_BUDGET {
            return Err(invalid());
        }
        length += size + usize::from(!group.is_empty());
        group.push(name);
    }
    if !group.is_empty() {
        patterns.push(format!("{prefix}({}){suffix}", group.join("|")));
    }
    Ok(patterns)
}

/// Helper paths stay unwritable at any letter case, and so does every
/// directory between the workspace and each of them. Seatbelt checks only
/// the paths an operation names, so otherwise a command could rename an
/// ancestor away and put a symlink to its own files in its place.
pub(super) fn denial_patterns(
    workspace: &Path,
    denials: &[PathBuf],
) -> Result<Vec<String>, RestrictedPytestError> {
    let mut patterns = Vec::new();
    for denial in denials {
        if !denial.starts_with(workspace) || denial == workspace {
            return Err(invalid());
        }
        patterns.push(format!("^{}(/.*)?$", ci(&denial.to_string_lossy())?));
        let mut ancestor = denial.parent();
        while let Some(directory) = ancestor.filter(|directory| *directory != workspace) {
            let pattern = format!("^{}$", ci(&directory.to_string_lossy())?);
            if !patterns.contains(&pattern) {
                patterns.push(pattern);
            }
            ancestor = directory.parent();
        }
    }
    Ok(patterns)
}

/// The network a run's inline Node source needs when it serves and fetches
/// only on literal loopback ports, derived again from the exact command
/// about to run: each port may be bound and accepted on, and connected to on
/// the loopback address. macOS does not limit binding and accepting to
/// loopback (see `workspace_grant::loopback_any_port`), so the run's
/// `server_setting` gives a server that names no loopback host one.
pub(super) fn loopback_rules(ports: &[u16]) -> Vec<String> {
    ports
        .iter()
        .flat_map(|port| {
            [
                format!("(allow network-bind (local ip \"localhost:{port}\"))"),
                format!("(allow network-inbound (local ip \"localhost:{port}\"))"),
                format!("(allow network-outbound (remote ip \"localhost:{port}\"))"),
            ]
        })
        .collect()
}

/// The line for a program that only connects to its port. No server in the box
/// can answer there, so nothing beside the program has to be read for one.
pub(super) fn connect_rules(ports: &[u16]) -> Vec<String> {
    ports
        .iter()
        .map(|port| format!("(allow network-outbound (remote ip \"localhost:{port}\"))"))
        .collect()
}

fn regex_rule(operations: &str, pattern: &str) -> String {
    format!("(deny {operations} (regex {}))", seatbelt_string(pattern))
}

pub(super) fn compose(
    input: &Input,
    system_roots: &[PathBuf],
    files: &[PathBuf],
) -> Result<String, RestrictedPytestError> {
    compose_with(input, system_roots, files, &GrantRules::default())
}

/// `compose` plus a local CLI grant's checked rules, which never follow the
/// credential denials.
pub(super) fn compose_with(
    input: &Input,
    system_roots: &[PathBuf],
    files: &[PathBuf],
    grant: &GrantRules,
) -> Result<String, RestrictedPytestError> {
    // The run's own Guard home names the daemon ports and state kept out of
    // the box; a blank or absent one keeps the caller's.
    let _guard_home = crate::browser_guard_origin::scope_call_guard_home(
        input.guard_home.as_deref().and_then(Path::to_str),
    );
    let workspace = &input.workspace;
    if !workspace.is_absolute() || !input.private_root.is_absolute() {
        return Err(invalid());
    }
    let linked = input
        .linked_git
        .as_ref()
        .map(|linked| linked.checked(workspace))
        .transpose()?;
    // A protected file with a second name is beyond every path rule below, so
    // its other names are withheld by their own paths at the end.
    let mut link_roots = vec![workspace.as_path()];
    link_roots.extend(linked.as_ref().map(|linked| linked.checkout()));
    let scratch = input.scratch_root.as_deref();
    if scratch.is_some_and(|root| {
        !crate::pretool::workspace_scratch_granted(
            root,
            workspace,
            input.home.as_deref(),
            input.guard_home.as_deref(),
        )
    }) {
        return Err(invalid());
    }
    link_roots.extend(scratch);
    let mut found = git_folders::Found::default();
    let aliases = links::protected_names(&link_roots, &mut found)?;
    // The only read grants a workspace run takes beyond the system and its
    // toolchain are scripts the command launches, each one regular file.
    let mut scripts = input
        .read_only_roots
        .iter()
        .filter(|r| !grant.reads.contains(*r));
    if scripts.any(|root| {
        !root.is_absolute()
            || root.starts_with(workspace)
            || !std::fs::symlink_metadata(root).is_ok_and(|meta| meta.file_type().is_file())
            || root.canonicalize().ok().as_deref() != Some(root.as_path())
            || root.to_str().is_none_or(|text| {
                crate::secret_path_probe::is_request_secret_path(text, None, None)
            })
    }) {
        return Err(invalid());
    }
    let mut extra_reads = existing(super::launch_roots::MAC_PROGRAM_ROOTS);
    extra_reads.extend(existing(&[
        "/private/var/select",
        "/private/var/db/timezone",
    ]));
    extra_reads.extend(input.exec_roots.iter().cloned());
    extra_reads.extend(input.read_only_roots.iter().cloned());
    // The session's shared `$TMPDIR`, when the caller names one, must be the
    // closed directory the session module made; anything else refuses.
    let session_tmp = input
        .session_tmp
        .as_deref()
        .map(|tmp| crate::contained_session_tmp::checked(tmp).ok_or_else(invalid))
        .transpose()?;
    let mut writable = vec![workspace.clone(), input.private_root.clone()];
    writable.extend(grant.writes.iter().cloned());
    writable.extend(session_tmp.clone());
    let session_tmp_exec = session_tmp.clone();
    let session_tmp_rules = session_tmp.clone();
    let mut roots = vec![workspace.clone(), input.private_root.clone()];
    roots.extend(session_tmp);
    roots.extend(linked.map(|linked| linked.checkout().to_path_buf()));
    // With contained entry on, the sibling checkouts the workspace's own
    // manifests depend on by path, read-only; the credential denials below
    // still cover what they hold.
    if input.derive_roots {
        roots.extend(super::super::derived_roots::declared(
            workspace,
            input.home.as_deref(),
            input.guard_home.as_deref(),
        ));
    }
    // What the user's own prompts named this session, read-only, under the
    // same credential denials.
    roots.extend(crate::contained_prompt_reads::rechecked(
        &input.session_reads,
        workspace,
        input.home.as_deref(),
        input.guard_home.as_deref(),
    ));
    roots.extend(scratch.map(Path::to_path_buf));
    roots.extend_from_slice(system_roots);
    roots.extend(super::user_site::homebrew_sites());
    if let Some(root) = &input.user_site_root {
        if !super::user_site::grantable(root) {
            return Err(invalid());
        }
        roots.push(root.clone());
    }
    roots.extend(extra_reads.iter().cloned());
    let mut metadata = vec![PathBuf::from("/")];
    metadata.extend(ancestor_paths(&roots));
    // Bun's resolver lists every directory above the working directory while
    // it looks for project files and fails outright when it cannot. A listing
    // shows names, never contents, and the credential denials below still
    // cover any ancestor they name.
    let mut listed: Vec<PathBuf> = workspace
        .ancestors()
        .skip(1)
        .map(Path::to_path_buf)
        .collect();
    if listed.is_empty() {
        listed.push(PathBuf::from("/"));
    }
    metadata.extend(existing(ROOT_LINKS));
    let mut files = files.to_vec();
    files.extend(existing(TOOLCHAIN_FILES));
    // A toolchain that links a binary and then runs it — `go test`, a cgo
    // build, a compiled test runner — writes it into the private directory
    // the plan gives the run for temporary files. That directory is the run's
    // own and already writable, as the workspace is, and the workspace is
    // executable too, so running what this command itself just built reaches
    // nothing the command could not already run. With contained entry on,
    // `$TMPDIR` is the session's shared directory instead, writable for the
    // same reason, so a program built there runs too.
    let mut executable = vec![workspace.clone(), input.private_root.clone()];
    executable.extend(session_tmp_exec);
    executable.extend(linked.map(|linked| linked.checkout().to_path_buf()));
    // The same sealed directories the reachability check names, so a command
    // judged containable is one the profile can actually run. The tools that
    // change the machine live here too, and they are stopped by what this
    // profile withholds rather than by where they sit: `(deny default)`
    // refuses the system operations `umount`, `nvram`, `shutdown` and `pfctl`
    // need, every mach service but the user-database lookup is unreachable so
    // `networksetup`, `systemsetup`, `diskutil` and `launchctl` cannot reach
    // configd, diskarbitrationd or launchd, nothing outside the workspace and
    // the run's private directory is writable, and the run is not root. The
    // privilege names above stay denied by literal path across all four
    // directories, as they already were.
    executable.extend(existing(super::launch_roots::MAC_PROGRAM_ROOTS));
    // The same sealed framework interpreter directories the reachability
    // check reaches, so a `rake` or `tclsh` script judged containable can
    // start the program its shebang names. They are named one by one rather
    // than as a subpath of the frameworks directory, which would also reach
    // the privileged helpers in the `Support`, `Helpers`, `XPCServices` and
    // `MachServices` trees beside them. Reads of that tree are already
    // granted with the rest of `/System`.
    executable.extend(super::launch_roots::mac_framework_program_directories());
    executable.extend(input.exec_roots.iter().cloned());
    let privileged = privileged_executables();
    let mut lines = vec![
        "(version 1)".to_owned(),
        "(deny default)".to_owned(),
        "(deny file-link)".to_owned(),
        "(allow process-fork)".to_owned(),
        format!("(allow process-exec {})", filter(&executable, "subpath")),
        format!("(deny process-exec {})", filter(&privileged, "literal")),
        "(allow signal (target self) (target children))".to_owned(),
        "(allow sysctl-read)".to_owned(),
        PYTHON_SEMAPHORES.to_owned(),
        // `getpwuid`, `getgrgid` and `getgrouplist` reach the user database
        // through this one opendirectoryd endpoint; without it `id`, Python's
        // `pwd`, Go's `os/user`, ssh and git cannot name the current user.
        // It answers the same account queries any process can make, and no
        // other mach service is reachable.
        format!("(allow mach-lookup (global-name \"{USER_DATABASE_SERVICE}\"))"),
        format!("(allow file-read-data {})", filter(&listed, "literal")),
        format!(
            "(allow file-read-metadata {})",
            filter(&metadata, "literal")
        ),
        format!(
            "(allow file-read* {} {})",
            filter(&roots, "subpath"),
            filter(&files, "literal")
        ),
        format!(
            "(allow file-write* {} (literal \"/dev/null\"))",
            filter(&writable, "subpath")
        ),
        // Moving the workspace itself would put it beyond every rule below.
        format!(
            "(deny file-write* {})",
            filter(std::slice::from_ref(workspace), "literal")
        ),
    ];
    let mut repositories: Vec<&Path> = vec![workspace, &input.private_root];
    repositories.extend(session_tmp_rules.as_deref());
    if let Some(linked) = linked {
        // A linked worktree's objects, refs and reflogs live in the main
        // checkout's `.git`, which its rules below cover as well.
        let (shared, _) = linked.files();
        let trees = linked.shared_trees();
        lines.push(format!(
            "(allow file-write* {} {})",
            filter(&trees, "subpath"),
            filter(&shared, "literal")
        ));
        let mut fixed = trees;
        fixed.push(linked.common.clone());
        lines.push(format!("(deny file-write* {})", filter(&fixed, "literal")));
        repositories.push(linked.checkout());
    }
    // Seatbelt checks only the paths an operation names, so a repository or
    // protected file built or edited in the private root, or in the session's
    // shared `$TMPDIR`, could be moved into the workspace inside a directory
    // whose own name is harmless. Every writable root therefore gets the same
    // rules, so such a file can never be created or named there to be moved.
    // The session's `$TMPDIR` takes the rules the private one it replaces had.
    for &root in &repositories {
        lines.push(regex_rule("file-write*", &git_exec_pattern(root)?));
        lines.push(regex_rule("file-write*", &bare_head_pattern(root)?));
        lines.push(regex_rule(
            "file-write*",
            &ref_store_repository_pattern(root)?,
        ));
        lines.push(regex_rule(
            "file-write-unlink",
            &head_carrier_pattern(root)?,
        ));
        for pattern in protected_patterns(root)? {
            lines.push(regex_rule("file-write*", &pattern));
        }
    }
    for pattern in git_folders::denial_patterns(&link_roots, &found)? {
        lines.push(regex_rule("file-write*", &pattern));
    }
    // The repository's own `HEAD`, which checkout and branch switches
    // rewrite, and its reflog, which every commit appends to.
    lines.push(format!(
        "(allow file-write* {})",
        filter(
            &[
                workspace.join(".git/HEAD"),
                workspace.join(".git/logs/HEAD")
            ],
            "literal"
        )
    ));
    if let Some(linked) = linked {
        lines.push(format!(
            "(allow file-write* {})",
            filter(&linked.files().1, "literal")
        ));
        // Its reflog directory holds a `HEAD`. Renaming it into a shared
        // tree would carry that `HEAD` past `bare_head_pattern`, so, as with
        // `head_carrier_pattern`, Git may create it but not move it.
        lines.push(format!(
            "(deny file-write-unlink {})",
            filter(&[linked.admin.join("logs")], "literal")
        ));
    }
    // After every allow above, the two `literal` ones included: no link in
    // Git's data, which a later Git run would write through.
    let shared = linked.map(|linked| linked.common.as_path());
    let git_data = found.git_folders.iter().map(PathBuf::as_path).chain(shared);
    lines.extend(git_folders::link_denials(&repositories, git_data)?);
    // After every allow above: the objects the undo journal does not copy.
    lines.extend(git_seal::rules(&workspace.join(".git"))?);
    if let Some(linked) = linked {
        lines.extend(git_seal::rules(&linked.common)?);
    }
    // A configured or linked hook is not under the workspace's `.git/hooks`.
    let mut withheld = refused_by_name(workspace);
    withheld.extend(refused_nested(&found.nested, workspace));
    if !withheld.is_empty() {
        lines.push(format!(
            "(deny process-exec* {})",
            filter(&withheld, "literal")
        ));
    }
    // Nor is a submodule's or a nested repository's, in any folder.
    lines.push(regex_rule(
        "process-exec*",
        &withheld_hook_pattern(workspace)?,
    ));
    let reopened = reopened_hooks(workspace, &found.nested)?;
    if !reopened.is_empty() {
        lines.push(format!(
            "(allow process-exec* {})",
            filter(&reopened, "literal")
        ));
    }
    for pattern in denial_patterns(workspace, &input.write_denials)? {
        lines.push(regex_rule("file-write*", &pattern));
    }
    lines.push(TCP_BIND_ONLY.to_owned());
    // The daemon's state is read again here, at launch: the port it settled
    // on may have changed since the command was judged.
    let home = std::env::var("HOME").ok();
    if !input.withhold_served_ports {
        lines.extend(port_rules(
            &input.command,
            input.cwd.to_str(),
            home.as_deref(),
        ));
    }
    lines.extend(grant.network.iter().cloned());
    // The egress broker, when the run has a session: its port is the one
    // route out of the box, and only by address (GSB-T066).
    if let Some(port) = input.broker_port.filter(|port| *port != 0) {
        lines.push(format!(
            "(allow network-outbound (remote ip \"localhost:{port}\"))"
        ));
    }
    // Guard's own home: its state file, store and sockets are never read,
    // written or connected to from a box, whatever root holds it (GSB-T121).
    let guard_home = guard_home_paths(&[workspace, &input.private_root]);
    if !guard_home.is_empty() {
        lines.push(format!(
            "(deny file-read* file-write* {})",
            filter(&guard_home, "subpath")
        ));
    }
    // Last, so no earlier allow can reopen a credential for reading or writing.
    for pattern in patterns() {
        lines.push(regex_rule("file-read* file-write*", &pattern));
    }
    if !aliases.closed.is_empty() {
        lines.push(format!(
            "(deny file-read* file-write* {})",
            filter(&aliases.closed, "literal")
        ));
    }
    let unwritable = [&aliases.unwritable[..], &aliases.indexes].concat();
    if !unwritable.is_empty() {
        lines.push(format!(
            "(deny file-write* {})",
            filter(&unwritable, "literal")
        ));
    }
    let withheld_names = [&aliases.closed[..], &unwritable].concat();
    if !withheld_names.is_empty() {
        let pinned = links::alias_ancestors(&link_roots, &withheld_names);
        if !pinned.is_empty() {
            lines.push(format!("(deny file-write* {})", filter(&pinned, "literal")));
        }
    }
    // The one exception: a committed, secret-free document those patterns
    // name, which the read review already opens. It is reopened for reading
    // only, by its exact canonical path, so writing, replacing or renaming it
    // stays denied by the rule above. Seatbelt matches only the paths an
    // operation names, so every directory between the workspace and the
    // document is pinned too: none can be renamed away, removed, or created
    // anew from another directory, which would put a different file at the
    // reopened path.
    let mut documents = crate::pretool::search_scope_tracked::sandbox_readable_documents(workspace);
    documents.retain(|document| !guard_home.iter().any(|home| document.starts_with(home)));
    if let (false, Ok(root)) = (documents.is_empty(), std::fs::canonicalize(workspace)) {
        let mut pinned: Vec<&Path> = documents
            .iter()
            .flat_map(|document| {
                document
                    .ancestors()
                    .skip(1)
                    .take_while(|directory| *directory != root && directory.starts_with(&root))
            })
            .collect();
        pinned.sort();
        pinned.dedup();
        for directory in pinned {
            if let Some(text) = directory.to_str() {
                lines.push(format!(
                    "(deny file-write* (literal {}))",
                    seatbelt_string(text)
                ));
            }
        }
        for document in &documents {
            if let Some(text) = document.to_str() {
                lines.push(format!(
                    "(allow file-read* (literal {}))",
                    seatbelt_string(text)
                ));
            }
        }
    }
    // Last of all: a Guard home inside the workspace is never read or written,
    // whatever an earlier rule reopened. The sink denies writes above it.
    if let Some(guard_home) = input
        .guard_home
        .as_deref()
        .and_then(|guard_home| crate::contained_entry::guard_home_within(workspace, guard_home))
    {
        lines.push(format!(
            "(deny file-read* file-write* {})",
            filter(&[guard_home], "subpath")
        ));
    }
    lines.extend(super::workspace_box_marks::rules(input)?);
    let profile = super::super::denial_tag::tagged(lines, input.denial_tag.as_deref())?.join("\n");
    // The self-check before each run (GSB-T066): whatever composed the
    // profile, the box may hold only the rules `network_rule_is_loopback`
    // names. Anything else is a composition fault, and the run fails closed.
    if !profile.lines().all(network_rule_is_loopback) {
        return Err(invalid());
    }
    Ok(profile)
}

/// Whether `line`, when it allows a network operation, allows exactly one
/// loopback endpoint: `localhost:<port>` or the `localhost:*` of an approved
/// loopback grant. The one other network line it takes is [`TCP_BIND_ONLY`],
/// character for character. Every line that allows no network passes.
pub(super) fn network_rule_is_loopback(line: &str) -> bool {
    if line == TCP_BIND_ONLY {
        return true;
    }
    let line = line.trim();
    let Some(allowed) = line.strip_prefix("(allow ") else {
        return true;
    };
    // The operations run up to the first filter or the closing parenthesis.
    let operations = allowed.split(['(', ')']).next().unwrap_or_default();
    let mut operations = operations.split_whitespace();
    if !operations
        .clone()
        .any(|operation| operation == "default" || operation.starts_with("network"))
    {
        return true;
    }
    if operations.nth(1).is_some() {
        return false;
    }
    let Some(rest) = ["bind", "inbound", "outbound"]
        .iter()
        .find_map(|operation| line.strip_prefix(&format!("(allow network-{operation} ")))
    else {
        return false;
    };
    let Some(endpoint) = ["(local ip \"localhost:", "(remote ip \"localhost:"]
        .iter()
        .find_map(|filter| rest.strip_prefix(filter))
        .and_then(|endpoint| endpoint.strip_suffix("\"))"))
    else {
        return false;
    };
    endpoint == "*" || endpoint.parse::<u16>().is_ok_and(|port| port != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_that_cannot_fit_in_a_fresh_group_is_rejected() {
        let long = "n".repeat(SEATBELT_PATTERN_BUDGET);
        assert!(bounded("^", &["ok", &long], "$").is_err());
        assert!(bounded("^", &["hooks", "plugins"], "$").is_ok());
    }

    #[test]
    fn the_self_check_admits_only_loopback_network_by_port() {
        for line in [
            "(allow network-outbound (remote ip \"localhost:48123\"))",
            "(allow network-bind (local ip \"localhost:*\"))",
            "(allow network-bind (local tcp \"localhost:*\"))",
            "(allow network-inbound (local ip \"localhost:3000\"))",
            "(deny network*)",
            "(allow file-read* (literal \"/w/network\"))",
            "(deny default)",
        ] {
            assert!(network_rule_is_loopback(line), "{line}");
        }
        for line in [
            "(allow network*)",
            "(allow network-outbound)",
            "(allow network-outbound (remote ip \"*:443\"))",
            "(allow network-outbound (remote tcp \"*:*\"))",
            "(allow network-bind)",
            "(allow network-bind (local tcp \"*:*\"))",
            "(allow network-bind (local tcp \"localhost:8080\"))",
            "(allow network-bind (local udp \"localhost:*\"))",
            "(allow network-bind (local tcp \"localhost:*\") (local ip \"*:*\"))",
            "(allow network-bind (local tcp \"localhost:*\"))(allow network-inbound)",
            "(allow network-inbound (local tcp \"localhost:*\"))",
            "(allow network-outbound (remote tcp \"localhost:*\"))",
            "(allow network-outbound (remote ip \"localhost:0\"))",
            "(allow network-outbound (remote ip \"localhost:1)) (allow network*\"))",
            "(allow network-outbound (remote unix-socket (path-literal \"/var/run/x\")))",
            "(allow default)",
            "(allow file-read* network-outbound)",
        ] {
            assert!(!network_rule_is_loopback(line), "{line}");
        }
    }
}
