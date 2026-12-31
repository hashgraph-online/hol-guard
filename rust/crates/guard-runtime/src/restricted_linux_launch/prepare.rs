//! Native discovery and one owner-only fixed-plan snapshot for bubblewrap.
use super::plan::{Result, DIRECTORY, FILENAME};
use super::sealed_folders::{remaining, Shared};
use crate::contained_box_facts as facts;
use guard_command::contained_stage_clock::{self as clock, Stage};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Instant;

/// How far the last launch preparation got, so a run that spends its whole budget names the step
/// it was in. The lane reads it from the sink's one-line refusal; it holds no path or value.
static PHASE: AtomicUsize = AtomicUsize::new(0);
const PHASES: [&str; 8] = [
    "native_budget_spent_before_images",
    "native_budget_spent_after_images",
    "native_budget_spent_after_runtime_roots",
    "native_budget_spent_after_workspace_index",
    "native_budget_spent_after_system_index",
    "native_budget_spent_after_aliases",
    "native_budget_spent_after_mapping_evidence",
    "native_budget_spent_after_plan_write",
];

/// The stage timer of the current step. It holds no result and decides nothing.
struct Steps(Option<clock::Timer>);
impl Steps {
    /// `step` is done and `stage` begins.
    fn next(&mut self, step: usize, stage: Stage) {
        PHASE.store(step, Ordering::Relaxed);
        drop(self.0.take());
        self.0 = Some(clock::start(stage));
    }
}

/// The reason code for a preparation that ran out of budget in its current step.
pub(crate) fn budget_spent_code() -> &'static str {
    code_for(PHASE.load(Ordering::Relaxed))
}

fn code_for(step: usize) -> &'static str {
    PHASES[step.min(PHASES.len() - 1)]
}

/// The steps that read the host's folders. They wait for the disk and write nothing.
const READING: std::ops::RangeInclusive<usize> = 1..=5;

/// Whether `message` names a preparation that ran out of budget while it read folders.
pub(crate) fn ran_out_reading(message: &str) -> bool {
    PHASES[READING]
        .iter()
        .any(|code| message.contains(&format!("({code})")))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    profile_version: String,
    workspace: PathBuf,
    cwd: PathBuf,
    private_root: PathBuf,
    allowed_executables: Vec<PathBuf>,
    read_only_roots: Vec<PathBuf>,
    output_roots: Vec<PathBuf>,
    command: Vec<String>,
    backend_executable: PathBuf,
    backend: String,
    platform: String,
    search_path: String,
}

const ROOTS: &[&str] = &[
    "/lib",
    "/lib64",
    "/usr/lib",
    "/usr/lib64",
    "/usr/share",
    "/usr/local/lib",
];
const FILES: &[&str] = &[
    "/etc/hosts",
    "/etc/ld.so.cache",
    "/etc/nsswitch.conf",
    "/etc/protocols",
    "/etc/resolv.conf",
    "/etc/services",
];
const PROFILES: &[&str] = &[
    "pytest-readonly-v2",
    "node-test-readonly-v1",
    "vitest-readonly-v1",
    "git-readonly-v1",
    "node-tool-readonly-v1",
    "node-build-output-v1",
    "python-eval-readonly-v1",
    "node-eval-readonly-v1",
];

fn canonical(path: &Path) -> Result<PathBuf> {
    path.canonicalize()
        .map_err(|_| "Linux runtime grant could not be resolved.")
}

fn native(operation: &str, input: &Value, deadline: Instant) -> Result<Value> {
    let result =
        guard_command::restricted_pytest::evaluate_with_deadline(operation, input, deadline);
    result
        .get("value")
        .cloned()
        .ok_or("Linux runtime evidence could not be admitted.")
}

type Indexed = Vec<(PathBuf, (u64, u64))>;

fn admit(
    (grants, discovered): (Vec<super::paths::Grant>, super::paths::Candidates),
    indexed: &mut Indexed,
    candidates: &mut super::paths::Candidates,
) {
    for (name, parents) in discovered {
        let known = candidates.entry(name).or_default();
        // A name like that of a package's first file is in thousands of folders.
        let (mut most, least) = if parents.len() > known.len() {
            (parents, std::mem::take(known))
        } else {
            (std::mem::take(known), parents)
        };
        most.extend(least);
        *known = most;
    }
    indexed.extend(
        grants
            .into_iter()
            .map(|(path, device, inode)| (path, (device, inode))),
    );
}

pub(super) fn argv(value: &Value, deadline: Instant) -> Result<Value> {
    argv_with_system(value, ROOTS, FILES, deadline)
}

/// System grants are parameters so tests can replay the plan without indexing
/// the host's library trees; production always passes the fixed lists above.
pub(super) fn argv_with_system(
    value: &Value,
    roots: &[&str],
    fixed_files: &[&str],
    deadline: Instant,
) -> Result<Value> {
    facts::preparing();
    let mut steps = Steps(None);
    steps.next(0, Stage::BoxPrograms);
    let input: Input =
        serde_json::from_value(value.clone()).map_err(|_| "Unexpected Linux execution profile.")?;
    if input.platform != "linux"
        || input.backend != "linux-bubblewrap"
        || !PROFILES.contains(&input.profile_version.as_str())
        || input.command.is_empty()
        || input.command.len() > 4096
    {
        return Err("Unexpected Linux execution profile.");
    }
    let private = fs::symlink_metadata(&input.private_root)
        .map_err(|_| "Unsafe Linux private execution directory.")?;
    if !private.is_dir()
        || private.uid() != nix::unistd::getuid().as_raw()
        || private.mode() & 0o077 != 0
    {
        return Err("Unsafe Linux private execution directory.");
    }
    let helper = canonical(
        &std::env::current_exe().map_err(|_| "The packaged Linux boundary is unavailable.")?,
    )?;
    let mut images = super::approved_images::resolve(&input.allowed_executables, canonical)?;
    let mut loaders = Vec::new();
    for image in &images {
        let mut prefix = [0u8; 4];
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(image)
            .map_err(|_| "Unverified Linux executable image.")?;
        file.read_exact(&mut prefix)
            .map_err(|_| "Unverified Linux executable image.")?;
        if &prefix == b"\x7fELF" {
            if let Some(loader) = super::elf::resolve(image)? {
                loaders.push(loader);
            }
        } else if !prefix.starts_with(b"#!") {
            return Err("Unverified Linux executable image.");
        }
    }
    images.extend(loaders);
    PHASE.store(1, Ordering::Relaxed);
    let system_roots: Vec<_> = roots
        .iter()
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
        .map(|p| canonical(&p))
        .collect::<Result<_>>()?;
    if system_roots.iter().any(|p| input.workspace.starts_with(p)) {
        return Err("Workspace overlaps a system runtime grant.");
    }
    let runtime_value = native(
        "runtime_roots",
        &json!({"allowed_executables":input.allowed_executables,
        "workspace":input.workspace,"private_root":input.private_root,"search_path":input.search_path}),
        deadline,
    )?;
    let runtime_roots: Vec<PathBuf> =
        serde_json::from_value(runtime_value).map_err(|_| "Invalid Linux runtime roots.")?;
    steps.next(2, Stage::BoxWorkspaceIndex);
    let home = crate::claude_hook_bridge::home_directory();
    facts::runtime_roots(
        &runtime_roots,
        &input.allowed_executables,
        &input.workspace,
        home.as_deref(),
    );
    let mut mounts: Vec<_> = roots
        .iter()
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
        .chain(runtime_roots.iter().cloned())
        .chain([helper.clone()])
        .collect();
    let mut indexed = Indexed::new();
    let mut candidates = super::paths::Candidates::new();
    let records_read = Mutex::new(Shared::default());
    let workspace_files = super::paths::walk(
        &input.workspace,
        super::discovery::ENTRY_LIMIT,
        deadline,
        0,
        super::discovery::ENTRY_LIMIT,
        &[],
        &records_read,
    )?;
    admit(workspace_files, &mut indexed, &mut candidates);
    steps.next(3, Stage::BoxSystemIndex);
    // What the run cannot start without: the executables with their loaders, and the runtime
    // folders. A system folder is never partly granted over one of these.
    let required: Vec<PathBuf> = images
        .iter()
        .chain(&runtime_roots)
        .map(|p| canonical(p))
        .collect::<Result<_>>()?;
    let mut list_roots = vec![input.workspace.clone()];
    let roots = system_roots
        .iter()
        .chain(&runtime_roots)
        .chain(&input.read_only_roots)
        .map(|p| canonical(p))
        .collect::<Result<BTreeSet<_>>>()?
        .into_iter()
        .collect();
    let walks = super::discovery::walks(roots, &input.workspace, &system_roots);
    for found in super::discovery::collect(&walks, &required, &records_read, deadline)? {
        admit(found, &mut indexed, &mut candidates);
    }
    for walk in walks {
        list_roots.push(walk.root.clone());
        mounts.push(walk.root);
    }
    steps.next(4, Stage::BoxMappings);
    let mut files: Vec<_> = fixed_files
        .iter()
        .map(PathBuf::from)
        .filter(|p| p.is_file())
        .map(|p| canonical(&p))
        .collect::<Result<_>>()?;
    if input.profile_version.starts_with("node-") || input.profile_version.starts_with("vitest-") {
        let ssl = PathBuf::from("/etc/ssl/openssl.cnf");
        if ssl.is_file() && canonical(&ssl)? == ssl {
            let metadata =
                fs::metadata(&ssl).map_err(|_| "Untrusted system OpenSSL configuration.")?;
            if metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
                return Err("Untrusted system OpenSSL configuration.");
            }
            files.push(ssl);
        }
    }
    for path in files {
        let metadata = fs::metadata(&path).map_err(|_| "Ambiguous Linux runtime read target.")?;
        if !super::system_links::grantable(&path, metadata.nlink()) {
            return Err("Ambiguous Linux runtime read target.");
        }
        indexed.push((path.clone(), (metadata.dev(), metadata.ino())));
        mounts.push(path);
    }
    // Each walk lists its files in path order, so one build of the map compares
    // neighbors only. For a path found twice the later identity counts.
    let indexed: BTreeMap<_, _> = indexed.into_iter().collect();
    for path in &input.output_roots {
        use std::os::unix::fs::DirBuilderExt;
        if !path.exists() {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(path)
                .map_err(|_| "Linux output boundary unavailable.")?;
        }
    }
    let write_roots: Vec<_> = std::iter::once(input.private_root.clone())
        .chain(input.output_roots.iter().cloned())
        .collect();
    // What the workspace bind buries is not bound, so it names no alias either.
    mounts.retain(|path| !path.starts_with(&input.workspace));
    // In process and typed: the system index can hold hundreds of thousands
    // of paths, and a JSON round trip of it would spend the launch deadline.
    let spelled = spelled_aliases(
        &input.allowed_executables,
        &input.workspace,
        &write_roots,
        &mounts,
    )?;
    PHASE.store(5, Ordering::Relaxed);
    let mut module_roots = super::discovery::module_roots(&runtime_roots, &system_roots);
    module_roots.extend(super::discovery::borrowed_packages(&input.read_only_roots));
    let mut records = guard_command::restricted_pytest::mapping_evidence(
        images.clone(),
        indexed.keys().cloned().collect(),
        module_roots,
        input.workspace.clone(),
        candidates,
        deadline,
    )
    .map_err(|_| "Linux runtime evidence could not be admitted.")?;
    steps.next(6, Stage::BoxPlan);
    let sizes = records.as_array().into_iter().flatten();
    facts::mapped(sizes.filter_map(|record| record["identity"][2].as_u64()));
    // Resolved once: a plan maps hundreds of images below as many mounts.
    let resolved = mounts
        .iter()
        .map(|destination| {
            let source = canonical(destination)?;
            let folder = source.is_dir();
            Ok((destination, source, folder))
        })
        .collect::<Result<Vec<_>>>()?;
    for record in records
        .as_array_mut()
        .ok_or("Invalid executable mapping evidence.")?
    {
        let image = PathBuf::from(
            record["path"]
                .as_str()
                .ok_or("Invalid executable mapping path.")?,
        );
        let mut aliases = BTreeSet::from([image.clone()]);
        for (destination, source, folder) in &resolved {
            if *folder && image.starts_with(source) {
                aliases.insert(
                    destination.join(
                        image
                            .strip_prefix(source)
                            .map_err(|_| "Invalid executable mapping path.")?,
                    ),
                );
            } else if *source == image {
                aliases.insert(destination.to_path_buf());
            }
        }
        for (alias, target) in &spelled {
            if *target == image {
                aliases.insert(alias.clone());
            }
        }
        record["targets"] = json!(aliases);
    }
    let writes = write_roots
        .iter()
        .map(|p| {
            let m = fs::metadata(p).map_err(|_| "Linux output boundary unavailable.")?;
            Ok(json!([p, m.dev(), m.ino()]))
        })
        .collect::<Result<Vec<_>>>()?;
    let shared = records_read
        .into_inner()
        .map_err(|_| "Linux workspace could not be indexed safely.")?;
    // One rule for a folder that only root can change stands for one rule for each file in it.
    // A mapped image keeps its own record, because the box replaces it with a sealed copy.
    let folders: BTreeMap<_, _> = shared
        .folders
        .into_iter()
        .map(|(path, device, inode)| (path, (device, inode)))
        .collect();
    let mapped = records
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|record| record["path"].as_str().map(PathBuf::from))
        .collect();
    let indexed = remaining(indexed, &folders, &mapped);
    // The package files read under a second name, for the box to admit.
    let linked: Vec<_> = indexed
        .iter()
        .filter(|(path, (device, inode))| shared.packages.verified(path, *device, *inode))
        .map(|(path, _)| path)
        .collect();
    let payload = json!({"schema":"guard-linux-readonly-plan.v2","mapping_records":records,"command":input.command,
        "read_roots":folders.iter().map(|(p,(d,i))|json!([p,d,i])).collect::<Vec<_>>(),"read_files":indexed.keys().collect::<Vec<_>>(),"list_roots":list_roots,"write_roots":write_roots,
        "executables":images,"read_identities":indexed.iter().map(|(p,(d,i))|json!([p,d,i])).collect::<Vec<_>>(),
        "write_identities":writes,"linked_files":linked,"device_files":["/dev/null","/dev/random","/dev/urandom"]});
    let raw =
        serde_json::to_vec(&payload).map_err(|_| "Linux execution plan could not be encoded.")?;
    let _validated = super::plan::parse(payload)?;
    if raw.len() as u64 > super::plan::MAX_BYTES || Instant::now() >= deadline {
        return Err("Linux execution plan exceeds its budget.");
    }
    let digest = format!("{:x}", Sha256::digest(&raw));
    super::index_snapshot::check(deadline)?;
    let snapshot = input.private_root.join(FILENAME);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&snapshot)
        .map_err(|_| "Linux execution snapshot could not be created.")?;
    super::index_snapshot::write_bytes(&mut file, &raw, deadline)?;
    PHASE.store(7, Ordering::Relaxed);
    let result = super::argv::compose(
        &input.backend_executable,
        &input.workspace,
        &input.cwd,
        &helper,
        mounts,
        write_roots,
        images,
        spelled,
        &snapshot,
        &digest,
        DIRECTORY,
    )?;
    super::index_snapshot::check(deadline)?;
    Ok(result)
}

/// Each approved program's spelled path, such as `/bin/sh`, mapped to the
/// file it resolves to, when nothing else makes that path visible inside the
/// sandbox. The sandbox binds an approved program at its resolved path, so a
/// test that starts `/bin/sh` would otherwise find no such file even though
/// the plan approved it. The spelled path gets the same sealed image; no new
/// program becomes reachable. Links between the two are covered the same way.
pub(super) fn spelled_aliases(
    allowed: &[PathBuf],
    workspace: &Path,
    write_roots: &[PathBuf],
    mounts: &[PathBuf],
) -> Result<BTreeMap<PathBuf, PathBuf>> {
    use std::path::Component;
    let mut spelled = BTreeMap::new();
    for path in allowed.iter().flat_map(|p| super::approved_images::hops(p)) {
        let plain = path.is_absolute()
            && path
                .components()
                .all(|part| matches!(part, Component::RootDir | Component::Normal(_)));
        if !plain
            || path.starts_with(workspace)
            || write_roots.iter().any(|root| path.starts_with(root))
            || mounts.iter().any(|mount| path.starts_with(mount))
        {
            continue;
        }
        // `..` behind a linked folder can name nothing; that hop needs no bind.
        let Ok(image) = canonical(&path) else {
            continue;
        };
        if image != path {
            spelled.insert(path, image);
        }
    }
    Ok(spelled)
}

#[cfg(test)]
mod phase_tests {
    use super::*;

    #[test]
    fn a_spent_budget_names_the_step_it_was_in_and_never_a_path() {
        assert_eq!(code_for(3), "native_budget_spent_after_workspace_index");
        assert_eq!(code_for(99), "native_budget_spent_after_plan_write");
        for code in PHASES {
            assert!(code.len() <= 60 && code.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
        }
    }
}
