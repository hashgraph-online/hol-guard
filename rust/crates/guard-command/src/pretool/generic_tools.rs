use super::{PreToolActionTypeV1, PreToolOperationV1};
use crate::pretool::generic::extract::GenericSignals;
use crate::CanonicalCommandV1;

#[path = "registry_installers.rs"]
mod registry_installers;
pub(in crate::pretool) use registry_installers::installs_from_registry;

fn compact(value: &str) -> String {
    value
        .chars()
        .filter(|character| character.is_ascii_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

fn tool_tokens(value: &str) -> Vec<String> {
    value
        .split(|character: char| !character.is_ascii_alphanumeric())
        .filter(|token| !token.is_empty())
        .map(|token| token.to_ascii_lowercase())
        .collect()
}

pub(super) fn tool_matches(tool: &str, terms: &[&str]) -> bool {
    let normalized = compact(tool);
    let tokens = tool_tokens(tool);
    terms.iter().any(|term| {
        let normalized_term = compact(term);
        if normalized == normalized_term {
            return true;
        }
        let term_tokens = tool_tokens(term);
        !term_tokens.is_empty()
            && tokens
                .windows(term_tokens.len())
                .any(|window| window == term_tokens.as_slice())
    })
}

fn is_mcp_tool(tool: &str) -> bool {
    let lowered = tool.to_ascii_lowercase();
    lowered.starts_with("mcp__")
        || lowered.starts_with("mcp_")
        || lowered == "mcp"
        || lowered == "mcptool"
        || lowered == "mcp_tool"
        // Grok's MCP dispatchers: the tool they call is in their input.
        || lowered == "use_tool"
        || lowered == "callmcptool"
        || lowered.contains("filesystem__")
        || (tool.contains('/') && !tool.starts_with('/'))
}

pub(in crate::pretool) fn is_package_tool(tool: &str) -> bool {
    tool_matches(
        tool,
        &[
            "npm",
            "pnpm",
            "yarn",
            "bun",
            "pip",
            "pipx",
            "poetry",
            "cargo",
            "gem",
            "brew",
            "apt",
            "dnf",
            "yum",
            "apk",
            "go get",
            "install package",
            "package",
        ],
    )
}

/// The package managers a shell command spells as its program. [`is_package_tool`]
/// reads a name token by token, which is what a harness tool's name needs
/// (`install_package`, `mcp__registry__npm_add`) but not what an executable
/// needs: `npm-run-all` runs the project's own scripts and installs nothing,
/// and reading its name as `npm` cost it both its containment and its reason.
/// These are the managers that reading already reached, so no program becomes
/// a package tool that was not one before.
const PACKAGE_EXECUTABLES: &[&str] = &[
    "apk",
    "apt",
    "apt-get",
    "brew",
    "bun",
    "cargo",
    "cargo-binstall",
    "cargo-install-update",
    "dnf",
    "gem",
    "npm",
    "pip",
    "pip-sync",
    "pipx",
    "pnpm",
    "poetry",
    "yarn",
    "yum",
];

/// Whether the program `executable` names is a package manager. The basename
/// is read without the extension Windows launches it by, and without the
/// version a manager carries, attached or hyphenated, so `pip3`, `pip3.12`,
/// `pip-3.12` and Fedora's `dnf-3` all read as the manager they launch.
pub(in crate::pretool) fn executable_is_package_tool(executable: &str) -> bool {
    let name = executable
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(executable)
        .to_ascii_lowercase();
    let name = name
        .rsplit_once('.')
        .filter(|(_, extension)| matches!(*extension, "exe" | "cmd" | "bat" | "ps1"))
        .map_or(name.as_str(), |(stem, _)| stem);
    let versionless = name
        .trim_end_matches(|character: char| character.is_ascii_digit() || character == '.')
        .trim_end_matches('-');
    PACKAGE_EXECUTABLES.contains(&name) || PACKAGE_EXECUTABLES.contains(&versionless)
}

fn is_network_tool(tool: &str) -> bool {
    tool_matches(
        tool,
        &[
            "web_fetch",
            "web_search",
            "webfetch",
            "websearch",
            "fetch_web",
            "http",
            "request",
            "network",
            "open_url",
            "visit_url",
            "download",
        ],
    )
}

fn is_browser_tool(tool: &str) -> bool {
    tool_matches(
        tool,
        &[
            "browser",
            "navigate",
            "click",
            "type",
            "open_page",
            "web_browser",
        ],
    )
}

fn is_process_service_tool(tool: &str) -> bool {
    tool_matches(
        tool,
        &[
            "process",
            "service",
            "systemctl",
            "kill",
            "terminate",
            "start_process",
            "stop_process",
            "restart_process",
            "spawn_process",
        ],
    )
}

fn is_config_tool(tool: &str) -> bool {
    tool_matches(
        tool,
        &["config", "settings", "permission", "policy", "preferences"],
    )
}

fn is_prompt_tool(tool: &str) -> bool {
    tool_matches(
        tool,
        &[
            "spawn_subagent",
            "subagent",
            "prompt",
            "message",
            "ask_user",
        ],
    )
}

/// Whether the tool's name says it collects a record of work that is already
/// under way: `get_command_or_subagent_output`, `read_task_output`. A name
/// that fetches a report is not a name that submits one, so these calls are
/// bookkeeping over work whose own call carried its proof.
fn is_result_retrieval_tool(tool: &str) -> bool {
    let tokens = tool_tokens(tool);
    let (Some(first), Some(last)) = (tokens.first(), tokens.last()) else {
        return false;
    };
    matches!(
        first.as_str(),
        "get" | "read" | "fetch" | "poll" | "collect" | "await"
    ) && matches!(
        last.as_str(),
        "output" | "outputs" | "result" | "results" | "status" | "log" | "logs"
    )
}

fn is_harness_tool(tool: &str) -> bool {
    tool_matches(
        tool,
        &[
            "harness",
            "session_start",
            "session_stop",
            "hook",
            "subagent",
            "agent_context",
        ],
    )
}

fn is_file_write_tool(tool: &str) -> bool {
    // `MultiEdit` is one token, so it never matches the `edit` term by itself.
    tool_matches(
        tool,
        &[
            "write",
            "edit",
            "multiedit",
            "patch",
            "replace",
            "delete",
            "mkdir",
            "create_file",
        ],
    )
}

fn is_file_read_tool(tool: &str) -> bool {
    tool_matches(
        tool,
        &[
            "read",
            "view",
            "open_file",
            "cat",
            "grep",
            "rg",
            "glob",
            "list_dir",
            "search",
        ],
    )
}

/// Claude Code's `PowerShell` tool always runs PowerShell, whatever the host,
/// so its command is parsed as PowerShell rather than guessed from the host.
/// A namespaced spelling such as `functions.PowerShell` names the same tool;
/// an MCP server's tool does not.
pub(super) fn command_dialect(tool: Option<&str>) -> &'static str {
    let powershell = tool.is_some_and(|tool| {
        let tool = tool.trim();
        !is_mcp_tool(tool)
            && tool
                .rsplit('.')
                .next()
                .is_some_and(|leaf| leaf.eq_ignore_ascii_case("powershell"))
    });
    if powershell {
        "powershell"
    } else {
        "posix"
    }
}

fn is_command_tool(tool: &str) -> bool {
    // tool_matches also recognizes namespaced forms such as functions.exec_command.
    tool_matches(
        tool,
        &[
            "bash",
            "powershell",
            "shell",
            "terminal",
            "run_command",
            "run_commands",
            "run_terminal_command",
            "execute_command",
            "exec_command",
            "execute_command_line",
            "exec",
        ],
    )
}

pub(super) fn package_command(model: &CanonicalCommandV1) -> bool {
    model.segments.iter().any(|segment| {
        (segment
            .executable
            .as_deref()
            .is_some_and(executable_is_package_tool)
            && !runs_code(segment))
            || installs_from_registry(segment)
    })
}

/// Bun is a JavaScript runtime as well as a package manager. `bun -e <code>`
/// and `bun <entry>.mjs` run code the way `node` does, not a package
/// operation; keep the command decision so the reason names what actually
/// needs review, and so these reach the same containment `node` reaches.
/// `bun install`, `bun add`, `bun run <task>` and `bun test` are unchanged.
fn runs_code(segment: &crate::CommandSegmentV1) -> bool {
    segment
        .executable
        .as_deref()
        .is_some_and(|executable| executable.rsplit(['/', '\\']).next() == Some("bun"))
        && segment.arguments.first().is_some_and(|argument| {
            matches!(argument.as_str(), "-e" | "--eval" | "-p" | "--print")
                || script_entry(argument)
        })
}

/// A first argument naming a JavaScript or TypeScript file. Bun runs that file
/// directly; none of its own verbs carry one of these suffixes, so reading the
/// suffix cannot take a package operation out of the package path.
fn script_entry(argument: &str) -> bool {
    !argument.starts_with('-')
        && std::path::Path::new(argument)
            .extension()
            .and_then(|extension| extension.to_str())
            .is_some_and(|extension| {
                matches!(
                    extension,
                    "js" | "mjs" | "cjs" | "jsx" | "ts" | "mts" | "cts" | "tsx"
                )
            })
}

/// Whether `infer_action_type` decides this call from the tool's name alone.
/// A recognized name gives the action its type, so the prompt-text gates leave
/// it to the proof that type carries. They cover what a prompt-typed action
/// used to carry: an inline prompt, or a tool whose name Guard does not know.
pub(super) fn tool_name_is_typed(tool: &str) -> bool {
    !tool.is_empty()
        && (is_mcp_tool(tool)
            || is_prompt_tool(tool)
            || tool == "yield"
            || is_harness_tool(tool)
            || is_browser_tool(tool)
            || is_package_tool(tool)
            || is_process_service_tool(tool)
            || is_config_tool(tool)
            || is_file_write_tool(tool)
            || is_file_read_tool(tool)
            || is_network_tool(tool)
            || is_command_tool(tool))
}

pub(super) fn infer_action_type(
    event: &str,
    event_hint: Option<&str>,
    tool_name: Option<&str>,
    signals: &GenericSignals,
) -> (PreToolActionTypeV1, PreToolOperationV1) {
    let tool = tool_name.unwrap_or_default();
    let event_compact = compact(event_hint.unwrap_or(event));
    if event_compact.contains("userprompt") {
        return (PreToolActionTypeV1::Prompt, PreToolOperationV1::Submit);
    }
    if is_mcp_tool(tool) {
        return (PreToolActionTypeV1::McpTool, PreToolOperationV1::Call);
    }
    if event_compact.contains("beforemcpexecution") {
        return (PreToolActionTypeV1::McpTool, PreToolOperationV1::Call);
    }
    if is_prompt_tool(tool) && !is_result_retrieval_tool(tool) {
        return (PreToolActionTypeV1::Prompt, PreToolOperationV1::Submit);
    }
    // Result reports need an explicit harness proof; referenced paths do not
    // turn an unproved report into an automatically allowed file read.
    if tool == "yield" {
        return (PreToolActionTypeV1::Harness, PreToolOperationV1::Set);
    }
    // A retrieval name reaches here only after the prompt branch declined it,
    // so it names the harness's own records either way.
    if is_harness_tool(tool) || is_prompt_tool(tool) {
        let operation = if is_result_retrieval_tool(tool) {
            PreToolOperationV1::Read
        } else if tool_matches(tool, &["stop", "end", "close"]) {
            PreToolOperationV1::Stop
        } else {
            PreToolOperationV1::Start
        };
        return (PreToolActionTypeV1::Harness, operation);
    }
    if is_browser_tool(tool) {
        return (PreToolActionTypeV1::Browser, PreToolOperationV1::Navigate);
    }
    if is_package_tool(tool) || signals.package_present {
        return (PreToolActionTypeV1::Package, PreToolOperationV1::Install);
    }
    if is_process_service_tool(tool) {
        let operation = if tool_matches(tool, &["kill", "stop", "terminate", "shutdown"]) {
            PreToolOperationV1::Stop
        } else {
            PreToolOperationV1::Start
        };
        return (PreToolActionTypeV1::ProcessService, operation);
    }
    if is_config_tool(tool) {
        return (PreToolActionTypeV1::Config, PreToolOperationV1::Set);
    }
    // Oh My Pi names its search tool `web_search`. Its `search` token is also a
    // file-read term, so the read branch below typed every web query as a local
    // file read and sent it to review instead of the plain-search proof.
    if tool_matches(tool, &["web_search", "websearch"]) {
        return (PreToolActionTypeV1::Network, PreToolOperationV1::Request);
    }
    if is_file_write_tool(tool) {
        return (PreToolActionTypeV1::FileWrite, PreToolOperationV1::Write);
    }
    if is_file_read_tool(tool) {
        return (PreToolActionTypeV1::FileRead, PreToolOperationV1::Read);
    }
    if is_network_tool(tool) {
        return (PreToolActionTypeV1::Network, PreToolOperationV1::Request);
    }
    // A named tool's `query` or `message` argument is that tool's input, not a
    // model prompt. Tools that really carry a prompt are matched by name above,
    // and an inline prompt arrives with no tool name at all. Typing every other
    // tool call as a prompt made an ordinary search read as a prompt risk.
    if signals.prompt_present && tool.is_empty() {
        return (PreToolActionTypeV1::Prompt, PreToolOperationV1::Submit);
    }
    if is_network_tool(tool) || !signals.url_values.is_empty() {
        return (PreToolActionTypeV1::Network, PreToolOperationV1::Request);
    }
    // Claude Code's and Qoder's `Monitor` runs its `command` in the shell
    // and streams the output back, so the command is judged as one.
    if signals.command.is_some() && (tool.is_empty() || tool == "Monitor" || is_command_tool(tool))
    {
        return (PreToolActionTypeV1::Command, PreToolOperationV1::Execute);
    }
    if event_compact.contains("beforeshellexecution") {
        return (PreToolActionTypeV1::Command, PreToolOperationV1::Execute);
    }
    if event_compact.contains("beforereadfile") {
        return (PreToolActionTypeV1::FileRead, PreToolOperationV1::Read);
    }
    if event_compact.contains("beforewritefile") {
        return (PreToolActionTypeV1::FileWrite, PreToolOperationV1::Write);
    }
    // A path alone types an unrecognized tool as a file read, which the generic
    // safe-path proof can allow. Text that reads like an instruction is not
    // covered by that proof, so a call carrying both stays unknown and keeps
    // its review rather than borrowing a read's allow.
    if !signals.path_values.is_empty() && !signals.prompt_present {
        return (PreToolActionTypeV1::FileRead, PreToolOperationV1::Read);
    }
    if signals.command.is_some() && tool.is_empty() {
        return (PreToolActionTypeV1::Command, PreToolOperationV1::Execute);
    }
    if event_compact.contains("session")
        || event_compact.contains("harness")
        || event_compact.contains("subagent")
    {
        return (PreToolActionTypeV1::Harness, PreToolOperationV1::Start);
    }
    (PreToolActionTypeV1::Unknown, PreToolOperationV1::Unknown)
}

#[cfg(test)]
#[path = "generic_tools_tests.rs"]
mod tests;
