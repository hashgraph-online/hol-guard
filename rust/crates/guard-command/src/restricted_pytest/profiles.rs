//! Native OS policy construction for a contained launch plan.
use super::authority::{ancestor_paths, dedupe_parent_paths, runtime_roots};
use super::credentials::{denials, patterns, seatbelt_string};
use super::framework_grants::{framework_grants, sealed_on_disk, FrameworkGrants};
use super::*;
use collection_links::collection_link_metadata;
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Input {
    profile_version: String,
    workspace: PathBuf,
    cwd: PathBuf,
    private_root: PathBuf,
    allowed_executables: Vec<PathBuf>,
    read_only_roots: Vec<PathBuf>,
    output_roots: Vec<PathBuf>,
    exec_roots: Vec<PathBuf>,
    write_denials: Vec<PathBuf>,
    command: Vec<String>,
    backend_executable: PathBuf,
    user_site_root: Option<PathBuf>,
    linked_git: Option<super::workspace_linked::LinkedGit>,
    #[serde(rename = "search_path")]
    _search_path: String,
    /// `workspace-contained-grant-v1` only: the plan's grant capabilities.
    capabilities: Vec<String>,
    /// `workspace-contained-grant-v1` only: the home a state directory must
    /// sit in; without it no state capability composes.
    home: Option<PathBuf>,
    /// The Guard home, which no derived root or prompted read may reach.
    guard_home: Option<PathBuf>,
    /// Paths the user's own prompts named this session, read-only; each one
    /// is checked again before it reaches the profile.
    session_reads: Vec<PathBuf>,
    /// The directory this session's contained runs share as `$TMPDIR`,
    /// writable; refused unless it is one `contained_session_tmp` accepts.
    session_tmp: Option<PathBuf>,
    /// Contained entry is on: grant the sibling checkouts the workspace's
    /// manifests depend on by path, read-only. Off, nothing is derived.
    #[serde(default)]
    derive_roots: bool,
    /// Contained entry only: the temporary folder the command moves into,
    /// read-only; checked again before it reaches the profile.
    #[serde(default)]
    scratch_root: Option<PathBuf>,
    /// `workspace-contained-v1` only: the egress broker's loopback port, the
    /// one network route a run with a broker session gets.
    broker_port: Option<u16>,
    /// The run was started without `server_setting`, so it gets no port to
    /// serve on: a script that changed since then may have earned one. A
    /// caller that does not say gets none either.
    #[serde(default = "withheld")]
    withhold_served_ports: bool,
    /// Workspace profiles only: `guard-run:<run id>`, written into every
    /// deny rule so the run's denials can be counted.
    denial_tag: Option<String>,
    /// Workspace profiles only: the file the run's box may read, and its
    /// sibling it may not, so the sink can find every process the box holds
    /// once the run ends (`workspace_box_marks`).
    box_marker: Option<PathBuf>,
    box_sentinel: Option<PathBuf>,
}

fn withheld() -> bool {
    true
}

#[path = "collection_links.rs"]
mod collection_links;
#[cfg(all(test, target_os = "macos"))]
#[path = "git_folders_box_tests.rs"]
mod git_folders_box_tests;
#[path = "linux_system_links.rs"]
mod linux_system_links;
#[cfg(all(test, target_os = "macos"))]
#[path = "mac_box_git_tests.rs"]
mod mac_box_git_tests;
#[path = "pytest_git_data.rs"]
mod pytest_git_data;
#[path = "workspace_box_marks.rs"]
mod workspace_box_marks;
#[cfg(test)]
#[path = "workspace_grant_profile_tests.rs"]
mod workspace_grant_profile_tests;
#[path = "workspace_profile.rs"]
pub(super) mod workspace_profile;
#[cfg(all(test, target_os = "macos"))]
#[path = "workspace_profile_app_rg_tests.rs"]
mod workspace_profile_app_rg_tests;
#[cfg(test)]
#[path = "workspace_profile_approval_escape_tests.rs"]
mod workspace_profile_approval_escape_tests;
#[cfg(all(test, target_os = "macos"))]
#[path = "workspace_profile_bind_tests.rs"]
mod workspace_profile_bind_tests;
#[cfg(test)]
#[path = "workspace_profile_credential_escape_tests.rs"]
mod workspace_profile_credential_escape_tests;
#[cfg(test)]
#[path = "workspace_profile_denial_tag_tests.rs"]
mod workspace_profile_denial_tag_tests;
#[cfg(test)]
#[path = "workspace_profile_git_seal_tests.rs"]
mod workspace_profile_git_seal_tests;
#[cfg(all(test, target_os = "macos"))]
#[path = "workspace_profile_hook_tests.rs"]
mod workspace_profile_hook_tests;
#[cfg(test)]
#[path = "workspace_profile_ipc_tests.rs"]
mod workspace_profile_ipc_tests;
#[cfg(test)]
#[path = "workspace_profile_loopback_tests.rs"]
mod workspace_profile_loopback_tests;
#[cfg(test)]
#[path = "workspace_profile_session_tests.rs"]
mod workspace_profile_session_tests;
#[cfg(all(test, target_os = "macos"))]
#[path = "workspace_profile_signal_tests.rs"]
mod workspace_profile_signal_tests;
#[cfg(test)]
#[path = "workspace_profile_tests.rs"]
mod workspace_profile_tests;

pub(super) const WORKSPACE_CONTAINED_PROFILE: &str = "workspace-contained-v1";
const READONLY: &[&str] = &[
    "pytest-readonly-v2",
    "node-test-readonly-v1",
    "vitest-readonly-v1",
    "git-readonly-v1",
    "node-tool-readonly-v1",
    "node-build-output-v1",
    "python-eval-readonly-v1",
    "node-eval-readonly-v1",
];
/// A read-only pytest run may bind a loopback socket, and nothing more.
/// `pytest-rerunfailures` binds `localhost:0` in `pytest_configure` whenever
/// `pytest-xdist` is installed, even for a run without `-n`, and pytest stops
/// with an internal error when that bind is refused. The plugin listens from
/// a background thread, where a refusal only warns. Seatbelt cannot name
/// port 0, and in practice it does not hold a bind to the loopback address
/// either, so the grant is safe only because a bound socket can do nothing:
/// `listen`, receiving a datagram and connecting out all stay denied. No
/// host process can reach the socket and the run cannot reach a service.
/// What a bind can still do is hold a port, so a host service that starts
/// on that port during the run gets `EADDRINUSE` until the socket closes or
/// the run ends.
const PYTEST_LOOPBACK_BIND: &[&str] = &["(allow network-bind (local ip \"localhost:*\"))"];
const MAC_ROOTS: &[&str] = &[
    "/System",
    "/Library/Apple",
    "/Library/Frameworks",
    "/opt/homebrew/Cellar",
    "/opt/homebrew/opt",
    "/usr/lib",
    "/usr/local/Cellar",
    "/usr/local/opt",
    "/usr/share",
];
const MAC_FILES: &[&str] = &[
    "/dev/null",
    "/dev/random",
    "/dev/urandom",
    "/private/etc/hosts",
    "/private/etc/protocols",
    "/private/etc/resolv.conf",
    "/private/etc/services",
];

fn filter(paths: &[PathBuf], kind: &str) -> String {
    paths
        .iter()
        .map(|p| format!("({kind} {})", seatbelt_string(&p.to_string_lossy())))
        .collect::<Vec<_>>()
        .join(" ")
}

fn existing(paths: &[&str]) -> Vec<PathBuf> {
    paths
        .iter()
        .map(PathBuf::from)
        .filter(|p| p.exists())
        .collect()
}

fn macos_profile(input: &Input) -> Result<String, RestrictedPytestError> {
    // Capabilities widen only the grant profile; on any other they are refused.
    if !input.capabilities.is_empty()
        && input.profile_version != super::workspace_grant::GRANT_PROFILE
    {
        return Err(RestrictedPytestError::new(
            PYTEST_INVALID_COMMAND_REASON_CODE,
            "Invalid restricted execution request.",
        ));
    }
    if input.profile_version == WORKSPACE_CONTAINED_PROFILE {
        return workspace_profile::compose(input, &existing(MAC_ROOTS), &existing(MAC_FILES));
    }
    if input.profile_version == super::workspace_grant::GRANT_PROFILE {
        let rules = super::workspace_grant::rules(
            &input.capabilities,
            &input.read_only_roots,
            input.home.as_deref(),
        )?;
        return workspace_profile::compose_with(
            input,
            &existing(MAC_ROOTS),
            &existing(MAC_FILES),
            &rules,
        );
    }
    let mut files = existing(MAC_FILES);
    if matches!(
        input.profile_version.as_str(),
        "node-test-readonly-v1"
            | "vitest-readonly-v1"
            | "node-tool-readonly-v1"
            | "node-build-output-v1"
            | "node-eval-readonly-v1"
    ) {
        files.extend(
            [
                "/opt/homebrew/etc/openssl@3/openssl.cnf",
                "/usr/local/etc/openssl@3/openssl.cnf",
            ]
            .iter()
            .map(PathBuf::from)
            .filter(|p| p.is_file()),
        );
    }
    compose_macos_profile(input, &existing(MAC_ROOTS), &files)
}

fn compose_macos_profile(
    input: &Input,
    system_roots: &[PathBuf],
    files: &[PathBuf],
) -> Result<String, RestrictedPytestError> {
    let mut roots = vec![input.workspace.clone(), input.private_root.clone()];
    roots.extend_from_slice(&input.read_only_roots);
    roots.extend_from_slice(system_roots);
    if let Some(root) = &input.user_site_root {
        if !super::user_site::grantable(root) {
            return Err(RestrictedPytestError::new(
                PYTEST_SANDBOX_UNAVAILABLE_REASON_CODE,
                "Unexpected user site grant.",
            ));
        }
        roots.push(root.clone());
    }
    roots.extend(runtime_roots(
        &input.allowed_executables,
        &input.workspace,
        Some(&input.private_root),
    ));
    let targets = if input.profile_version == "pytest-readonly-v2" {
        collection_link_metadata(input)?
    } else {
        vec![]
    };
    let mut ancestors = roots.clone();
    ancestors.extend_from_slice(&input.allowed_executables);
    ancestors.extend_from_slice(&targets);
    let mut metadata = vec![PathBuf::from("/")];
    metadata.extend(targets);
    metadata.extend(ancestor_paths(&ancestors));
    let readonly = READONLY.contains(&input.profile_version.as_str());
    let mut writes = if readonly {
        vec![]
    } else {
        vec![input.workspace.clone()]
    };
    writes.extend_from_slice(&input.output_roots);
    writes.push(input.private_root.clone());
    let immutable: Vec<PathBuf> = input
        .allowed_executables
        .iter()
        .filter(|p| !path_is_within(p, &input.workspace))
        .cloned()
        .collect();
    // A framework interpreter re-execs a binary beside itself, so its version
    // directory is granted as a subpath and the privileged names are denied
    // back out; everything else stays an exec list of the binaries themselves.
    // A version root is granted as a subpath only when no one but root can
    // write it; otherwise its executables, and the interpreter its stub
    // re-execs, keep literal grants below.
    let FrameworkGrants {
        roots: framework_roots,
        interpreters,
    } = framework_grants(
        &input.allowed_executables,
        &input.workspace,
        &writes,
        sealed_on_disk,
    );
    let mut named: Vec<PathBuf> = input
        .allowed_executables
        .iter()
        .filter(|path| !path_is_within_any(path, &framework_roots))
        .cloned()
        .collect();
    named.extend(interpreters);
    if named.is_empty() && framework_roots.is_empty() {
        return Err(RestrictedPytestError::new(
            PYTEST_INVALID_COMMAND_REASON_CODE,
            "Contained run has no executable to allow.",
        ));
    }
    let mut lines = vec![
        "(version 1)".to_owned(),
        "(deny default)".to_owned(),
        "(deny file-link)".to_owned(),
        "(allow process-fork)".to_owned(),
        format!(
            "(allow process-exec {})",
            // An allow with no filter at all allows every exec, so a run with
            // nothing to execute denies instead.
            [
                filter(&named, "literal"),
                filter(&framework_roots, "subpath")
            ]
            .iter()
            .filter(|part| !part.is_empty())
            .cloned()
            .collect::<Vec<_>>()
            .join(" ")
        ),
        "(allow signal (target self) (target children))".to_owned(),
        "(allow sysctl-read)".to_owned(),
        workspace_profile::PYTHON_SEMAPHORES.to_owned(),
        "(allow file-read-data (literal \"/\"))".to_owned(),
        format!(
            "(allow file-read-metadata {})",
            filter(&metadata, "literal")
        ),
        format!(
            "(allow file-read* {} {})",
            filter(&roots, "subpath"),
            filter(files, "literal")
        ),
        format!(
            "(allow file-write* {} (literal \"/dev/null\"))",
            filter(&writes, "subpath")
        ),
    ];
    // Granting a directory rather than a list of binaries would otherwise let
    // a command reach a privileged name inside it, so the exec grant for a
    // framework carries the same denial the workspace profile uses.
    if !framework_roots.is_empty() {
        let position = lines
            .iter()
            .position(|line| line.starts_with("(allow process-exec "))
            .unwrap_or(lines.len() - 1);
        lines.insert(
            position + 1,
            format!(
                "(deny process-exec {})",
                filter(&workspace_profile::privileged_executables(), "literal")
            ),
        );
    }
    if !immutable.is_empty() {
        lines.push(format!(
            "(deny file-write* {})",
            filter(&immutable, "literal")
        ));
    }
    if input.profile_version == "pytest-readonly-v2" {
        lines.extend(PYTEST_LOOPBACK_BIND.iter().map(|line| (*line).to_owned()));
    } else if input.profile_version == "pytest-restricted-v1" {
        lines.push(super::workspace_grant::TCP_BIND_ONLY.to_owned());
    }
    if readonly {
        lines.extend(denials(matches!(
            input.profile_version.as_str(),
            "vitest-readonly-v1" | "node-build-output-v1"
        )));
    } else {
        lines.extend(pytest_git_data::macos_rules(&input.workspace)?);
        lines.extend(workspace_box_marks::rules(input)?);
    }
    Ok(lines.join("\n"))
}

#[cfg(test)]
pub(super) fn replay_profile(input: &Value, grants: &Value) -> Value {
    let input: Input = serde_json::from_value(input.clone()).unwrap();
    let roots: Vec<PathBuf> = serde_json::from_value(grants["roots"].clone()).unwrap();
    let files: Vec<PathBuf> = serde_json::from_value(grants["files"].clone()).unwrap();
    json!({"value":compose_macos_profile(&input,&roots,&files).unwrap()})
}

fn bubblewrap_argv(input: &Input) -> Result<Vec<String>, RestrictedPytestError> {
    // A non-read-only profile gets a writable workspace here, which would drop
    // this profile's protected paths. Linux containment is a separate change.
    if input.profile_version == WORKSPACE_CONTAINED_PROFILE
        || input.profile_version == super::workspace_grant::GRANT_PROFILE
        || !input.capabilities.is_empty()
    {
        return Err(RestrictedPytestError::new(
            PYTEST_SANDBOX_UNAVAILABLE_REASON_CODE,
            "The workspace sandbox profile is not available on Linux.",
        ));
    }
    if READONLY.contains(&input.profile_version.as_str()) {
        return Err(RestrictedPytestError::new(
            PYTEST_SANDBOX_UNAVAILABLE_REASON_CODE,
            "Read-only Linux namespace requires its mapping authority.",
        ));
    }
    let mut argv = vec![input.backend_executable.to_string_lossy().into_owned()];
    argv.extend(
        [
            "--die-with-parent",
            "--new-session",
            "--unshare-all",
            "--unshare-net",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
        ]
        .map(str::to_owned),
    );
    let mut roots = existing(linux_system_links::ROOTS);
    roots.extend(existing(linux_system_links::FILES));
    roots.extend(runtime_roots(
        &input.allowed_executables,
        &input.workspace,
        Some(&input.private_root),
    ));
    roots.extend(
        input
            .allowed_executables
            .iter()
            .filter(|p| !path_is_within(p, &input.workspace))
            .cloned(),
    );
    let workspace = input.workspace.to_string_lossy().into_owned();
    let private = input.private_root.to_string_lossy().into_owned();
    argv.extend(["--bind".to_owned(), workspace.clone(), workspace]);
    for path in pytest_git_data::linux_read_only(&input.workspace)? {
        let path = path.to_string_lossy().into_owned();
        argv.extend(["--ro-bind".to_owned(), path.clone(), path]);
    }
    argv.extend([
        "--dir".to_owned(),
        private.clone(),
        "--bind".to_owned(),
        private.clone(),
        private,
    ]);
    let mounts = dedupe_parent_paths(&roots);
    for root in &mounts {
        let root = root.to_string_lossy().into_owned();
        argv.extend(["--ro-bind".to_owned(), root.clone(), root]);
    }
    let own = [&*input.workspace, &*input.private_root];
    let allowed = &input.allowed_executables;
    let command = linux_system_links::started(&input.command, allowed, &mounts, &own);
    let names = linux_system_links::needed(allowed, &command);
    argv.extend(linux_system_links::arguments(&names, &mounts, &own));
    argv.extend([
        "--chdir".to_owned(),
        input.cwd.to_string_lossy().into_owned(),
        "--".to_owned(),
    ]);
    argv.extend(command);
    Ok(argv)
}

pub(super) fn evaluate(operation: &str, input: &Value) -> Option<Value> {
    if !matches!(
        operation,
        "macos_profile" | "collection_link_metadata" | "bubblewrap_argv"
    ) {
        return None;
    }
    let result = serde_json::from_value::<Input>(input.clone())
        .map_err(|_| {
            RestrictedPytestError::new(
                PYTEST_INVALID_COMMAND_REASON_CODE,
                "Invalid restricted execution request.",
            )
        })
        .and_then(|input| match operation {
            "macos_profile" => macos_profile(&input).map(|v| json!(v)),
            "collection_link_metadata" => collection_link_metadata(&input).map(|v| json!(v)),
            "bubblewrap_argv" => bubblewrap_argv(&input).map(|v| json!(v)),
            _ => unreachable!(),
        });
    Some(match result {
        Ok(value) => json!({"value":value}),
        Err(error) => crate::restricted_command::error_reply(error),
    })
}
