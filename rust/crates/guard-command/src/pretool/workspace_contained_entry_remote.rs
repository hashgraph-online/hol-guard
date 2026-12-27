//! Programs that could only fail in the sandbox, which has no network, no
//! cloud credential and no privilege to grant. A command that names one keeps
//! its review: a routing hint, not a boundary.

use super::super::NETWORK_CLIENTS;
use crate::sfrs_patterns::{GIT_GLOBAL_FLAG_OPTIONS, GIT_GLOBAL_OPTIONS_WITH_VALUE};

/// Programs whose only purpose is a privilege the sandbox never grants.
const PRIVILEGE_PROGRAMS: [&str; 5] = ["sudo", "doas", "su", "login", "pkexec"];
/// Programs that exist to act on a remote service, or on a browser that runs
/// outside the sandbox. The sandbox has no network and no cloud credential, so
/// a run there could only fail.
const REMOTE_SERVICE_PROGRAMS: [&str; 32] = [
    "agent-browser",
    "ansible",
    "ansible-playbook",
    "aws",
    "az",
    "cdk",
    "cdktf",
    "crane",
    "doctl",
    "firebase",
    "flyctl",
    "gcloud",
    "gh",
    "glab",
    "gsutil",
    "helm",
    "heroku",
    "kubectl",
    "netlify",
    "playwright-cli",
    "pulumi",
    "railway",
    "rclone",
    "s3cmd",
    "serverless",
    "skopeo",
    "supabase",
    "terraform",
    "terragrunt",
    "tofu",
    "twine",
    "vercel",
];
/// Programs that run locally unless a subcommand reaches a remote, with the
/// subcommands that do.
const REMOTE_SUBCOMMANDS: [(&[&str], &[&str]); 2] = [
    (&["git"], &["clone", "fetch", "ls-remote", "pull", "push"]),
    (
        &[
            "bun", "cargo", "gem", "just", "make", "npm", "pnpm", "poetry", "uv", "yarn",
        ],
        &["deploy", "login", "publish", "push", "yank"],
    ),
];

/// Whether `segment` is a remote, publish or deploy call: a remote service
/// program, or a program whose subcommand reaches one. The first two operands
/// are read, so `npm run deploy` counts. Global options and their values can
/// stand before the subcommand, so it is also located past them.
pub(super) fn acts_on_a_remote_service(segment: &crate::CommandSegmentV1) -> bool {
    let words = || {
        segment
            .executable
            .iter()
            .chain(&segment.wrapper_chain)
            .chain(segment.tokens.first())
            .map(|word| super::super::super::executable_basename(word))
    };
    words().any(|name| REMOTE_SERVICE_PROGRAMS.contains(&name))
        // A browser control channel must keep its review even when launched
        // through a wrapper or a platform-specific browser executable.
        || segment.arguments.iter().any(|argument| {
            matches!(
                argument.split('=').next().unwrap_or_default(),
                "--remote-debugging-port" | "--remote-debugging-pipe" | "--start-debugger-server"
            )
        })
        || REMOTE_SUBCOMMANDS.iter().any(|(programs, subcommands)| {
            let Some(program) = words().find(|name| programs.contains(name)) else {
                return false;
            };
            let named = |argument: &String| subcommands.contains(&argument.as_str());
            let operands = || {
                segment
                    .arguments
                    .iter()
                    .filter(|argument| !argument.starts_with('-'))
            };
            // Git's verb is the first word past its global options; `push` in
            // `git stash push` names no remote.
            if program == "git" {
                return git_subcommand_reaches_a_remote(&segment.arguments, subcommands);
            }
            if operands().take(2).any(named) {
                return true;
            }
            // Which word an unknown tool's option takes is not known, so with
            // one present, or a workspace selector, any operand may be it.
            let hidden = segment.arguments.iter().any(|argument| {
                argument.starts_with('-') || matches!(argument.as_str(), "workspace" | "workspaces")
            });
            hidden && operands().any(named)
        })
}

/// Whether the subcommand after Git's global options is one of `remote`. An
/// option not known here, or an alias defined on the line, counts as one.
fn git_subcommand_reaches_a_remote(arguments: &[String], remote: &[&str]) -> bool {
    let mut words = arguments.iter().map(String::as_str);
    while let Some(word) = words.next() {
        if !word.starts_with('-') {
            return remote.contains(&word);
        }
        if GIT_GLOBAL_FLAG_OPTIONS.contains(&word) {
            continue;
        }
        let (name, attached) = match word.split_once('=') {
            Some((name, value)) => (name, Some(value)),
            None => (word, None),
        };
        if !GIT_GLOBAL_OPTIONS_WITH_VALUE.contains(&name) {
            return true;
        }
        let Some(value) = attached.or_else(|| words.next()) else {
            return true;
        };
        let value = value.trim_matches(['"', '\'']).to_ascii_lowercase();
        if matches!(name, "-c" | "--config-env") && value.starts_with("alias.") {
            return true;
        }
    }
    false
}

/// A network client or a privilege program: either would only fail in the
/// sandbox, so the review is the better answer.
pub(super) fn hint_program(name: &str) -> bool {
    NETWORK_CLIENTS.contains(&name) || PRIVILEGE_PROGRAMS.contains(&name)
}

#[cfg(test)]
#[path = "workspace_contained_entry_remote_tests.rs"]
mod tests;
