//! Programs that could only fail in the sandbox, which has no network, no
//! cloud credential and no privilege to grant. A command that names one keeps
//! its review: a routing hint, not a boundary.

use super::super::NETWORK_CLIENTS;

/// Programs whose only purpose is a privilege the sandbox never grants.
const PRIVILEGE_PROGRAMS: [&str; 5] = ["sudo", "doas", "su", "login", "pkexec"];
/// Programs that exist to act on a remote service. The sandbox has no network
/// and no cloud credential, so a run there could only fail.
const REMOTE_SERVICE_PROGRAMS: [&str; 30] = [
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

/// Whether `segment` is a remote, publish or deploy call. The first two
/// operands are read, so `npm run deploy` and `git -C ../lib pull` count.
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
        || REMOTE_SUBCOMMANDS.iter().any(|(programs, subcommands)| {
            words().any(|name| programs.contains(&name))
                && segment
                    .arguments
                    .iter()
                    .filter(|argument| !argument.starts_with('-'))
                    .take(2)
                    .any(|argument| subcommands.contains(&argument.as_str()))
        })
}

/// A network client or a privilege program: either would only fail in the
/// sandbox, so the review is the better answer.
pub(super) fn hint_program(name: &str) -> bool {
    NETWORK_CLIENTS.contains(&name) || PRIVILEGE_PROGRAMS.contains(&name)
}
