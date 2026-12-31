//! Workspace launch vocabulary shared with installed clients on every host.
//! Only the native host selector decides which executable is trusted.

pub const MAC_BACKEND: &str = "macos-seatbelt";
pub const LINUX_BACKEND: &str = "linux-bubblewrap";
pub const MAC_SHELL: &[&str] = &["/bin/sh", "-c"];
pub const LINUX_SHELLS: [&[&str]; 2] = [
    &["/bin/bash", "--posix", "-c"],
    &["/usr/bin/bash", "--posix", "-c"],
];

/// The native sink handles its optional scratch root separately. Older
/// launchers must reject it because they cannot pin the directory.
pub const PLAN_FIELDS: [&str; 20] = [
    "profile_version",
    "backend",
    "backend_executable",
    "workspace",
    "cwd",
    "executable",
    "command",
    "command_sha256",
    "allowed_executables",
    "read_only_roots",
    "exec_roots",
    "write_denials",
    "linked_git",
    "sandbox_path",
    "bootstrap_git",
    "prefix_command",
    "native_suffix",
    "denied_capabilities",
    "grant_identity_hash",
    "capabilities",
];

pub fn contract(feature: &str, command: &str) -> serde_json::Value {
    serde_json::json!({
        "feature": feature,
        "command": command,
        "fields": PLAN_FIELDS,
        "backends": {"darwin": MAC_BACKEND, "linux": LINUX_BACKEND},
    })
}
