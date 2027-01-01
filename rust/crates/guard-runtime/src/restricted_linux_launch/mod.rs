//! The private namespace launcher executes only the fixed, hash-bound plan.
#[cfg(target_os = "linux")]
mod approved_images;
#[cfg(target_os = "linux")]
mod argv;
#[cfg(target_os = "linux")]
mod json;
mod mapping_records;
mod mounts;
#[cfg(target_os = "linux")]
mod plan;
mod socket;
#[cfg(unix)]
mod system_links;
type BoundaryResult<T> = Result<T, &'static str>;
#[cfg(target_os = "linux")]
mod admission;
#[cfg(all(test, target_os = "linux"))]
mod alias_tests;
#[cfg(all(test, target_os = "linux"))]
mod borrowed_packages_tests;
#[cfg(all(test, target_os = "linux"))]
mod boundary_tests;
#[cfg(target_os = "linux")]
mod capabilities;
#[cfg(target_os = "linux")]
mod device_tree;
#[cfg(any(target_os = "linux", all(test, unix)))]
mod discovery;
#[cfg(unix)]
mod elf;
#[cfg(unix)]
mod index_snapshot;
#[cfg(target_os = "linux")]
mod landlock;
#[cfg(target_os = "linux")]
mod mapping_copy;
#[cfg(target_os = "linux")]
mod mappings;
#[cfg(unix)]
mod node_option;
#[cfg(unix)]
mod paths;
#[cfg(target_os = "linux")]
mod pipeline;
#[cfg(target_os = "linux")]
mod prepare;
#[cfg(target_os = "linux")]
mod read;
#[cfg(unix)]
mod sealed_folders;
#[cfg(unix)]
mod subtree_size;
#[cfg(all(test, target_os = "linux"))]
mod tests;
#[cfg(unix)]
mod walk_units;

/// The step a launch preparation was in when its budget ran out.
#[cfg(target_os = "linux")]
pub(crate) fn budget_spent_code() -> &'static str {
    prepare::budget_spent_code()
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn budget_spent_code() -> &'static str {
    crate::request_context_op::BUDGET_EXCEEDED
}

/// Whether `message` names a preparation that ran out of budget while it read folders.
#[cfg(target_os = "linux")]
pub(crate) fn ran_out_reading(message: &str) -> bool {
    prepare::ran_out_reading(message)
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn ran_out_reading(_message: &str) -> bool {
    false
}

/// Give up every capability and any way to gain one, for this process and all
/// it starts, and check that the kernel says so.
#[cfg(target_os = "linux")]
pub(crate) fn drop_all_capabilities() -> Result<(), &'static str> {
    capabilities::drop_all()
}

pub(crate) fn evaluate(
    operation: &str,
    input: &serde_json::Value,
    deadline: std::time::Instant,
) -> serde_json::Value {
    if operation == "linux_socket_filter" {
        return match input["machine"]
            .as_str()
            .ok_or("Unsupported Linux socket-filter architecture.")
            .and_then(socket::instructions)
        {
            Ok(instructions) => serde_json::json!({"value":{"instructions":instructions}}),
            Err(message) => {
                serde_json::json!({"reason_code":"pytest_restricted_sandbox_unavailable","message":message})
            }
        };
    }
    if operation == "linux_mount_targets" {
        let result = input["raw_hex"]
            .as_str()
            .ok_or("Malformed namespace mount snapshot.")
            .and_then(|v| hex::decode(v).map_err(|_| "Malformed namespace mount snapshot."))
            .and_then(|v| mounts::targets(&v))
            .map(|targets| serde_json::json!({"targets":targets}));
        return reply(result);
    }
    if operation == "linux_validate_records" {
        let result = serde_json::from_value::<std::collections::BTreeSet<std::path::PathBuf>>(input["approved_paths"].clone())
            .map_err(|_| "Unbound executable mapping.")
            .and_then(|approved| mapping_records::validate(&input["records"],&approved))
            .map(|v| serde_json::json!({"records":v.into_iter().map(|v| (v.path,v.identity,v.digest,v.aliases)).collect::<Vec<_>>()}));
        return reply(result);
    }
    #[cfg(unix)]
    if operation == "linux_read_grants" {
        let result = input["root"]
            .as_str()
            .and_then(|root| input["max_entries"].as_u64().map(|limit| (root, limit)))
            .ok_or("Invalid Linux workspace discovery boundary.")
            .and_then(|(root, limit)| {
                usize::try_from(limit)
                    .map_err(|_| "Invalid Linux workspace discovery boundary.")
                    .and_then(|limit| paths::collect(std::path::Path::new(root), limit, deadline))
            })
            .and_then(|value| {
                input["result_snapshot"]
                    .as_str()
                    .ok_or("Linux workspace index transport is unavailable.")
                    .and_then(|path| {
                        index_snapshot::write(std::path::Path::new(path), &value, deadline)
                    })
            });
        return reply(result);
    }
    #[cfg(unix)]
    if operation == "linux_elf_loader" {
        return reply(
            input["executable"]
                .as_str()
                .ok_or("Invalid Linux executable.")
                .and_then(|path| elf::resolve(std::path::Path::new(path)))
                .map(|v| serde_json::json!(v)),
        );
    }
    #[cfg(unix)]
    if operation == "linux_node_option" {
        return reply(
            input["executable"]
                .as_str()
                .ok_or("Invalid Linux executable.")
                .map(|path| {
                    serde_json::json!(node_option::answer(std::path::Path::new(path), deadline))
                }),
        );
    }
    #[cfg(target_os = "linux")]
    let result = match operation {
        "linux_readonly_argv" => prepare::argv(input, deadline),
        _ => Err("Unsupported Linux execution operation."),
    };
    #[cfg(not(target_os = "linux"))]
    let result: Result<serde_json::Value, &str> = {
        let _ = (operation, input, deadline);
        Err("No native Linux execution boundary is available.")
    };
    reply(result)
}

fn reply(result: BoundaryResult<serde_json::Value>) -> serde_json::Value {
    match result {
        Ok(value) => serde_json::json!({"value":value}),
        Err(message) => {
            serde_json::json!({"reason_code":"pytest_restricted_sandbox_unavailable","message":message})
        }
    }
}

#[cfg(target_os = "linux")]
fn enter(digest: &str) -> plan::Result<()> {
    let mut plan = read::load(digest)?;
    // Only after the plan loads, which it does only inside the launch namespace.
    plan.shared_memory = Some(device_tree::seal()?);
    pipeline::enter(plan)
}

/// The launch helper's first line when it could not enforce the boundary.
pub(crate) const REFUSED_LINE: &str = "HOL Guard could not enforce the validated Linux execution boundary. Execution was not started.";

pub(crate) fn launch(digest: &str) -> i32 {
    #[cfg(target_os = "linux")]
    let result = enter(digest);
    #[cfg(not(target_os = "linux"))]
    let result: Result<(), &str> = {
        let _ = digest;
        Err("Unsupported Linux boundary.")
    };
    if let Err(reason) = result {
        crate::runtime_output::stderr_line(format_args!("{REFUSED_LINE}"));
        // The reason is a fixed sentence, never a path or an argument, so it is safe to show.
        crate::runtime_output::stderr_line(format_args!("Boundary check failed: {reason}"));
    }
    126
}
