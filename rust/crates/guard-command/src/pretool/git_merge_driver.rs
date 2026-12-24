//! Whether a configured merge driver can start a program of its own.
//!
//! A `.gitattributes` rule selects `merge.<name>.driver` for the paths it
//! matches, and Git runs that command for each of them. The one value that
//! starts nothing worth a review is `true`: Git's documentation gives it as
//! the way to keep the current side of a file (`merge.ours.driver = true`).
//! It exits without reading its input, and Git finds it on the search path
//! that Git itself came from. Any other value, even `true %A` or a path that
//! ends in `true`, still counts as a program.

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
}
