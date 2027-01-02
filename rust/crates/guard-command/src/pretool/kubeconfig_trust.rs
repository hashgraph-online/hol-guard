//! Trust for a kubeconfig named on the command line or in `KUBECONFIG`.
//!
//! A kubeconfig can run a credential plugin (`exec`, `auth-provider`) and make
//! `kubectl` read local files and send them to the server it names
//! (`tokenFile`, client certificate and key files). One that carries none of
//! those fields only selects a server, so it is accepted wherever it lives.
//! So is one whose login is written out in the file (`token`,
//! `client-certificate-data`, `client-key-data`): it runs nothing, reads no
//! other file, and sends only what the file already holds.
//! Any other is accepted only from a location the agent's working tree
//! cannot supply: not below the working directory, not inside any Git
//! checkout, not in a temporary directory, and not writable by other users.

use std::fs;
use std::path::Path;

const MAX_KUBECONFIG_BYTES: u64 = 1024 * 1024;

/// Field names that run code, read local credential files, or route traffic.
const ACTIVE_TERMS: [&str; 9] = [
    "exec",
    "auth-provider",
    "cmd-path",
    "token",
    "password",
    "client-key",
    "client-certificate",
    "proxy-url",
    "as-user-extra",
];

pub(super) fn trusted_kubeconfig(value: &str, context: crate::pretool::PathContext<'_>) -> bool {
    if value.is_empty() || value.contains([':', ';', '$', '`', '~', '\n', '\r']) {
        return false;
    }
    let path = Path::new(value);
    let path = if path.is_absolute() {
        path.to_path_buf()
    } else if let Some(cwd) = context.cwd {
        Path::new(cwd).join(path)
    } else {
        return false;
    };
    let Ok(canonical) = fs::canonicalize(&path) else {
        return false;
    };
    let Ok(metadata) = fs::metadata(&canonical) else {
        return false;
    };
    if !metadata.is_file() || metadata.len() > MAX_KUBECONFIG_BYTES {
        return false;
    }
    let Ok(text) = crate::pretool::regular_file::read_regular_to_string(&canonical) else {
        return false;
    };
    only_selects_a_server(&text) || outside_agent_trees(&canonical, &metadata, context)
}

/// Whether the file runs nothing, reads no other credential file and routes
/// nothing. A YAML or JSON escape can spell a field name these terms would
/// miss, so a file that holds a backslash is not read here.
fn only_selects_a_server(text: &str) -> bool {
    if text.contains('\\') {
        return false;
    }
    let rest: Vec<&str> = text.lines().filter(|line| !inline_login(line)).collect();
    let lowered = rest.join("\n").to_ascii_lowercase();
    !ACTIVE_TERMS.iter().any(|term| lowered.contains(term))
}

/// A whole line that gives a login by value, as `kubectl` writes one: the
/// exact field name, one space and one plain token or base64 word. The same
/// field in any other layout keeps the location check.
fn inline_login(line: &str) -> bool {
    let line = line.trim_start_matches(' ');
    let line = line.strip_prefix("- ").unwrap_or(line);
    ["token: ", "client-certificate-data: ", "client-key-data: "]
        .iter()
        .find_map(|field| line.strip_prefix(field))
        .is_some_and(|value| {
            !value.is_empty()
                && value.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric()
                        || matches!(byte, b'+' | b'/' | b'=' | b'-' | b'_' | b'.')
                })
        })
}

/// `KUBECONFIG=~/<path>` at the front of the command. In an assignment the
/// shell expands a leading unquoted `~/` to its HOME, so the setting names
/// `<path>` under the declared home whenever the shell's HOME is that home,
/// and the kubeconfig there passes the same trust check as any other. A quoted
/// or escaped tilde stays literal and names a `~` directory below the working
/// directory, which the agent can create, so the text has to spell the setting
/// exactly as the parser read it, with no quote or backslash anywhere in it.
pub(super) fn trusted_home_kubeconfig_setting(
    text: &str,
    value: &str,
    context: crate::pretool::PathContext<'_>,
) -> bool {
    let Some(rest) = value.strip_prefix("~/") else {
        return false;
    };
    if cfg!(windows)
        || !context.shell_home_matches
        || rest.is_empty()
        // `~//absolute` is still below shell HOME; Path::join would replace HOME.
        || rest.starts_with('/')
        || rest.contains(['~', '\'', '"', '\\', ' ', '\t'])
    {
        return false;
    }
    let spelled = format!("KUBECONFIG={value}");
    if !text
        .trim_start()
        .strip_prefix(spelled.as_str())
        .is_some_and(|after| after.starts_with([' ', '\t']))
    {
        return false;
    }
    let Some(home) = context
        .home_dir
        .filter(|home| Path::new(home).is_absolute())
    else {
        return false;
    };
    Path::new(home)
        .join(rest)
        .to_str()
        .is_some_and(|path| trusted_kubeconfig(path, context))
}

fn outside_agent_trees(
    path: &Path,
    metadata: &fs::Metadata,
    context: crate::pretool::PathContext<'_>,
) -> bool {
    let Some(cwd) = context.cwd.filter(|cwd| !cwd.is_empty()) else {
        return false;
    };
    let canonical_cwd = fs::canonicalize(cwd).ok();
    if path.starts_with(cwd)
        || canonical_cwd
            .as_ref()
            .is_some_and(|directory| path.starts_with(directory))
        || crate::pretool::trusted_location::temporary_location(path)
        || path
            .ancestors()
            .skip(1)
            .any(|ancestor| ancestor.join(".git").exists())
    {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.mode() & 0o022 != 0 {
            return false;
        }
    }
    #[cfg(not(unix))]
    let _ = metadata;
    true
}
