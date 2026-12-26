//! Oh My Pi 19.2 runs `bash` in the tool's `cwd` argument; 19.3 and later
//! dropped that argument and run every command in the session directory. The
//! hook cannot tell which host it serves, so a call that names a directory is
//! judged both there and in the session directory, and the stricter verdict
//! stands. A command that is harmless where it names but destructive in the
//! session directory therefore keeps the session directory's verdict.

use crate::pretool::PathContext;
use guard_contracts::{GuardExecutionEnvironmentV1, PreToolResultV1};

/// How much a verdict holds a call back when two directories disagree. A
/// review asks the person, while a containment verdict runs the call without
/// asking, so a review in either directory outranks containment in the other:
/// the call would otherwise run unasked where the review was needed.
fn rank(action: &str) -> u8 {
    match action {
        "allow" => 0,
        "warn" => 1,
        "sandbox-required" => 2,
        "review" => 3,
        "require-reapproval" => 4,
        _ => 5,
    }
}

/// The stricter of the verdict where the call names and the one in the
/// session directory. A tie keeps the named directory's verdict, so its
/// reason is unchanged whenever the session run adds nothing, except that a
/// verdict about sensitive data is never dropped for one that is not: later
/// policy may discharge an ordinary review, but not a sensitive one.
///
/// Containment the session run alone needs becomes a review instead: Guard's
/// contained run starts where the call names and authorizes the command there
/// again, where it needs no sandbox, so it would refuse to run it.
pub(super) fn stricter(
    named: PreToolResultV1,
    session: PreToolResultV1,
    review: impl FnOnce() -> PreToolResultV1,
) -> PreToolResultV1 {
    let (named_rank, session_rank) = (rank(&named.minimum_action), rank(&session.minimum_action));
    let asks = |action: &str| rank(action) >= rank("review");
    let sensitive = (asks(&named.minimum_action) && named.action.sensitive_target)
        || (asks(&session.minimum_action) && session.action.sensitive_target);
    let session_only = session.action.sensitive_target && !named.action.sensitive_target;
    let mut result = if session_rank > named_rank {
        if session.minimum_action == "sandbox-required" {
            return review();
        }
        session
    } else if session_rank == named_rank && asks(&session.minimum_action) && session_only {
        session
    } else {
        named
    };
    result.action.sensitive_target |= sensitive;
    result
}

/// Whether the command can only print an error in the session directory: it
/// runs Git there, and Git finds no repository.
///
/// A session opened in a folder of checkouts is the usual reason to name a
/// directory at all, and `git fetch` in such a folder has no configuration to
/// prove, so judging it there would ask about a command that does nothing.
/// Only commands made of whole Git subcommands that stop in Git's setup, and
/// of plain `echo` and `printf`, are answered for: no step can create the
/// repository a later one would find.
///
/// Like the fetch proof for a repository that exists, this reads the disk
/// before the command runs. Another process that could add a repository in
/// between could as well rewrite the configuration that proof has just read,
/// so this answer trusts nothing the ordinary one does not.
pub(super) fn only_fails_in_session(
    command: &str,
    context: PathContext<'_>,
    execution_environment: Option<&GuardExecutionEnvironmentV1>,
) -> bool {
    // `$?` is the one expansion read here; it expands to a number.
    if command
        .replace("$?", "")
        .contains(['<', '>', '$', '`', '*', '?', '[', '{', '~', '\n', '\r'])
    {
        return false;
    }
    let Ok(model) = crate::parse_command(&crate::CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: "posix".to_owned(),
        transport: "shell_string".to_owned(),
        extraction_provenance: "pre-tool-generic".to_owned(),
    }) else {
        return false;
    };
    model.confidence == "exact"
        && !model.path_overridden
        && model.wrapper_chain.is_empty()
        && !model.segments.is_empty()
        && model.segments.iter().all(|segment| {
            segment.environment_names.is_empty()
                && segment.wrapper_chain.is_empty()
                && !segment.path_overridden
                && match segment.executable.as_deref() {
                    Some("git") => segment
                        .arguments
                        .first()
                        .is_some_and(|verb| NEEDS_REPOSITORY.contains(&verb.as_str())),
                    Some("echo") => true,
                    // `printf -v PATH` would change which `git` runs next.
                    Some("printf") => !crate::pretool::printf_words::printf_sets_variable(segment),
                    _ => false,
                }
        })
        && context
            .cwd
            .is_some_and(|session| crate::pretool::git_route_without_repository(session, context))
        && crate::pretool::git_config::trusted_launch("git", context, execution_environment)
}

/// Subcommands that stop with `not a git repository` before they read an
/// operand, a setting or the network when Git finds no repository.
const NEEDS_REPOSITORY: &[&str] = &["fetch", "log", "merge-base", "rev-list", "show", "status"];

#[cfg(all(test, unix))]
mod tests {
    use super::only_fails_in_session;

    #[test]
    fn only_git_that_stops_in_setup_is_answered_for() {
        let home = std::fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!("guard-omp-session-run-{}", std::process::id()));
        let session = home.join("org");
        std::fs::create_dir_all(&session).unwrap();
        // A fixed environment: test runners export loader and Git variables
        // that the launch check refuses.
        let environment = guard_contracts::GuardExecutionEnvironmentV1 {
            path: std::env::var("PATH").unwrap(),
            environment_names: vec!["HOME".to_owned(), "PATH".to_owned()],
            environment_digest: "0".repeat(64),
            home: home.to_str().map(str::to_owned),
            ..Default::default()
        };
        let context = crate::pretool::PathContext::for_session(
            home.to_str(),
            session.to_str(),
            Some(&environment),
        );
        let fails = |command: &str| only_fails_in_session(command, context, Some(&environment));
        for command in [
            "git fetch origin main",
            "git fetch origin main && git log -3 --oneline; printf 'exit=%s\\n' \"$?\"",
        ] {
            assert!(fails(command), "{command}");
        }
        for command in [
            "git init && git fetch origin main",
            "git clone https://github.com/example-org/a.git . && git fetch",
            "git -C app fetch origin main",
            "git --git-dir=app/.git fetch origin main",
            "GIT_DIR=app/.git git fetch origin main",
            "git diff a.txt b.txt",
            "git fetch origin main && rm -rf build",
            "git fetch origin main > notes.txt",
            "git log -1 && echo $(rm -rf build)",
            "printf -v PATH %s tools; git status",
            "printf '%s%n' tools PATH; git status",
            "cd app && git fetch origin main",
            "",
        ] {
            assert!(!fails(command), "{command}");
        }
        // A repository there makes the same command real.
        std::fs::create_dir_all(session.join(".git")).unwrap();
        assert!(!fails("git fetch origin main"));
        let _ = std::fs::remove_dir_all(&home);
    }
}
