//! The resource limits the launcher applies before it starts a sandboxed
//! command.
//!
//! A run on Linux that may start Node is bounded by the memory it can write,
//! not by its address space: V8 and WebAssembly reserve inaccessible ranges
//! far larger than their working heap, and a 4 GiB address space leaves no
//! room for a single WebAssembly memory. `RLIMIT_DATA` counts the heap and
//! private writable maps on the kernels Guard runs on. It is per process, not
//! an aggregate RSS limit, and does not count shared maps, so the wider
//! address space is never granted without it and never to any other run.

#[cfg(any(target_os = "linux", test))]
use std::path::Path;

use nix::sys::resource::Resource;

const CPU_SECONDS: u64 = 1200;
const ADDRESS_SPACE_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// The address space of a Linux run whose writable memory is bounded. One
/// WebAssembly memory reserves about 10 GiB and a test run opens several in
/// every worker.
const RESERVED_BYTES: u64 = 1024 * 1024 * 1024 * 1024;
/// V8 maps half a gigabyte of code range, counted as writable, for the main
/// thread and again for each worker thread, whether or not it is used.
const ISOLATE_BYTES: u64 = 576 * 1024 * 1024;
/// Worker pools follow the processor count; a small machine still runs a few.
const ISOLATES: std::ops::RangeInclusive<u64> = 8..=128;
/// Programs that are Node or start it.
#[cfg(any(target_os = "linux", test))]
const NODE_WORDS: [&str; 12] = [
    "node", "nodejs", "npm", "npx", "pnpm", "pnpx", "yarn", "yarnpkg", "bun", "bunx", "deno",
    "corepack",
];
/// What a Node project's folder holds.
#[cfg(any(target_os = "linux", test))]
const NODE_PROJECT: [&str; 2] = ["package.json", "node_modules"];
/// The most entries of a workspace searched for a Node project.
#[cfg(any(target_os = "linux", test))]
const MAX_ENTRIES: usize = 512;
const FILE_SIZE_BYTES: u64 = 256 * 1024 * 1024;
const OPEN_FILES: u64 = 256;

pub(super) fn resources(ceiling: u64) -> guard_contained_process::ResourceLimits {
    guard_contained_process::ResourceLimits {
        cpu_seconds: CPU_SECONDS,
        memory_bytes: ADDRESS_SPACE_BYTES,
        file_bytes: FILE_SIZE_BYTES,
        open_files: OPEN_FILES,
        processes: ceiling,
    }
}

/// The memory a Linux Node run may write: the usual bound, and beside it the code
/// ranges of as many isolates as there are processors.
fn writable_bytes(processors: u64) -> u64 {
    ADDRESS_SPACE_BYTES + ISOLATE_BYTES * processors.clamp(*ISOLATES.start(), *ISOLATES.end())
}

/// Bound a Node run's memory: what it can write, in place of its address space.
/// Where that bound does not hold, the address space of every other run is the
/// bound, so a run that never starts Node goes on as it would without it.
fn bound_node_memory(writable: u64, mut enforce: impl FnMut(Resource, u64) -> bool) -> bool {
    (enforce(Resource::RLIMIT_DATA, writable) && enforce(Resource::RLIMIT_AS, RESERVED_BYTES))
        || enforce(Resource::RLIMIT_AS, ADDRESS_SPACE_BYTES)
}

/// `words`, the argv of a project sandbox's backend, named for the launcher
/// with Node's memory bounds when `argv`, run in `workspace`, may start it.
#[cfg(any(target_os = "linux", test))]
pub(in crate::contained_workspace_sink) fn backend(
    words: Vec<serde_json::Value>,
    workspace: &Path,
    argv: &[String],
) -> Option<Vec<String>> {
    let node = may_start_node(workspace, argv).then(|| Some(super::NODE_MEMORY.to_owned()));
    node.into_iter()
        .chain(words.into_iter().map(|word| match word {
            serde_json::Value::String(word) => Some(word),
            _ => None,
        }))
        .collect()
}

/// Whether `argv` names Node or a tool that starts it, or `workspace` or a
/// folder directly in it is a Node project, which a script or a task file may
/// start.
#[cfg(any(target_os = "linux", test))]
fn may_start_node(workspace: &Path, argv: &[String]) -> bool {
    let project = |folder: &Path| NODE_PROJECT.iter().any(|name| folder.join(name).exists());
    argv.iter()
        .flat_map(|text| text.split(|c: char| !(c.is_ascii_alphanumeric() || "._-".contains(c))))
        .any(|word| NODE_WORDS.contains(&word) || NODE_PROJECT.contains(&word))
        || project(workspace)
        || std::fs::read_dir(workspace).is_ok_and(|entries| {
            entries
                .take(MAX_ENTRIES)
                .flatten()
                .any(|entry| project(&entry.path()))
        })
}

/// Lower this process's limits for the sandboxed command, with `ceiling`
/// processes and, when `node`, a Node run's memory bounds on Linux. `false`
/// when no bound on a Node run's memory could be enforced.
pub(super) fn apply(ceiling: u64, node: bool) -> bool {
    lower(Resource::RLIMIT_CPU, CPU_SECONDS);
    if node && cfg!(target_os = "linux") {
        let processors = std::thread::available_parallelism().map_or(1, |count| count.get() as u64);
        if !bound_node_memory(writable_bytes(processors), enforce) {
            return false;
        }
    } else {
        lower(Resource::RLIMIT_AS, ADDRESS_SPACE_BYTES);
    }
    lower(Resource::RLIMIT_FSIZE, FILE_SIZE_BYTES);
    lower(Resource::RLIMIT_NOFILE, OPEN_FILES);
    #[cfg(not(target_vendor = "apple"))]
    lower(Resource::RLIMIT_NPROC, ceiling);
    #[cfg(target_vendor = "apple")]
    let _ = ceiling;
    true
}

/// Lower `resource` to `requested` without raising either limit; a limit
/// the platform refuses is left as it is.
fn lower(resource: Resource, requested: u64) {
    let Ok((soft, hard)) = nix::sys::resource::getrlimit(resource) else {
        return;
    };
    let (soft, hard) = lowered(soft, hard, requested);
    let _ = nix::sys::resource::setrlimit(resource, soft, hard);
}

/// Lower `resource` to `requested`, and whether both limits now hold at or
/// below it.
fn enforce(resource: Resource, requested: u64) -> bool {
    enforce_with(
        requested,
        || nix::sys::resource::getrlimit(resource),
        |soft, hard| nix::sys::resource::setrlimit(resource, soft, hard),
    )
}

fn enforce_with(
    requested: u64,
    mut get: impl FnMut() -> nix::Result<(u64, u64)>,
    set: impl FnOnce(u64, u64) -> nix::Result<()>,
) -> bool {
    let Ok((soft, hard)) = get() else {
        return false;
    };
    let (soft, hard) = lowered(soft, hard, requested);
    if set(soft, hard).is_err() {
        return false;
    }
    get().is_ok_and(|(soft, hard)| soft <= requested && hard <= requested)
}

fn lowered(soft: u64, hard: u64, requested: u64) -> (u64, u64) {
    let infinite = libc::RLIM_INFINITY;
    let hard = if hard == infinite {
        requested
    } else {
        requested.min(hard)
    };
    let soft = if soft == infinite {
        hard
    } else {
        requested.min(soft).min(hard)
    };
    (soft, hard)
}

#[cfg(test)]
#[path = "contained_workspace_sink_limits_tests.rs"]
mod tests;
