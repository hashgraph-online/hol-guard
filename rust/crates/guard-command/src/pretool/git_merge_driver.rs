//! Whether a configured merge driver can start a program of its own.
//!
//! A `.gitattributes` rule selects `merge.<name>.driver` for the paths it
//! matches, and Git runs that command for each of them. The one value that
//! starts nothing worth a review is `true`: Git's documentation gives it as
//! the way to keep the current side of a file (`merge.ours.driver = true`).
//! It exits without reading its input. Any other value, even `true %A` or a
//! path that ends in `true`, still counts as a program.
//!
//! Git starts a command without shell characters itself, so this `true` is
//! the first program of that name on the search path and not the shell's own.
//! It has to come from a location the agent cannot plant a file in, the rule
//! `git` itself is held to. Git also looks in its own program folder first.
//! That folder holds the helpers every Git command runs, so it is trusted as
//! `git` is, and an environment that moves it (`GIT_EXEC_PATH`) is refused.

use std::path::Path;

use guard_contracts::GuardExecutionEnvironmentV1;

use super::git_remote_config::GitConfig;

/// The driver command that leaves the current side of a file as it is.
pub(in crate::pretool) fn keeps_the_current_side(command: &str) -> bool {
    command == "true"
}

/// Whether any configured driver can start a program. Every scope's value
/// counts, since any of them could be the one Git reads last.
pub(in crate::pretool) fn starts_a_program(effective: &GitConfig) -> bool {
    effective.iter().any(|(key, values)| {
        let key = key.to_ascii_lowercase();
        key.starts_with("merge.")
            && key.ends_with(".driver")
            && !values.iter().all(|value| keeps_the_current_side(value))
    })
}

/// Whether no driver is configured, or the `true` Git would start for one is
/// the system's. [`starts_a_program`] refuses every other command.
pub(in crate::pretool) fn finds_the_system_true(
    effective: &GitConfig,
    home: &Path,
    cwd: &Path,
    execution_environment: Option<&GuardExecutionEnvironmentV1>,
) -> bool {
    let configured = effective.keys().any(|key| {
        let key = key.to_ascii_lowercase();
        key.starts_with("merge.") && key.ends_with(".driver")
    });
    !configured || system_true(home, cwd, execution_environment)
}

/// Whether the search path is one every directory reads alike and its first
/// `true` is an executable in a trusted location. Git passes over a file it
/// cannot execute and starts the next one on the path, so a `true` without the
/// owner's execute bit says nothing about the program that runs.
pub(in crate::pretool) fn system_true(
    home: &Path,
    cwd: &Path,
    execution_environment: Option<&GuardExecutionEnvironmentV1>,
) -> bool {
    super::git_signature_helper::search_path(execution_environment).is_some()
        && super::git_config_trust::trusted_command("true", home, cwd, execution_environment)
            .is_some_and(|program| executable(&program))
}

#[cfg(unix)]
fn executable(program: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(program).is_ok_and(|metadata| metadata.permissions().mode() & 0o100 != 0)
}

#[cfg(not(unix))]
fn executable(_program: &Path) -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::{starts_a_program, GitConfig};

    fn starts(values: &[&str]) -> bool {
        let mut config = GitConfig::new();
        config.insert(
            "merge.ours.driver".to_owned(),
            values.iter().map(|value| (*value).to_owned()).collect(),
        );
        starts_a_program(&config)
    }

    #[test]
    fn only_the_keep_this_side_driver_starts_nothing() {
        assert!(!starts_a_program(&GitConfig::new()));
        assert!(!starts(&["true"]));
        assert!(!starts(&["true", "true"]));
        for values in [
            &["true; id"][..],
            &["true %A"],
            &["true "],
            &["/tmp/true"],
            &["./true"],
            &["sh -c id %O %A %B"],
            &[""],
            &["id", "true"],
            &["true", "id"],
        ] {
            assert!(starts(values), "{values:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_true_git_would_pass_over_is_not_the_one_it_starts() {
        use super::executable;
        use std::os::unix::fs::PermissionsExt;
        let folder = tempfile::tempdir().unwrap();
        let program = folder.path().join("true");
        assert!(!executable(&program));
        std::fs::write(&program, "").unwrap();
        for (mode, runs) in [(0o644, false), (0o611, false), (0o755, true)] {
            std::fs::set_permissions(&program, std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(executable(&program), runs, "{mode:o}");
        }
    }
}
