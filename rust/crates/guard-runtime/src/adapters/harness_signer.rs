//! The Developer ID team that signs each harness executable Guard can verify.
//!
//! A harness's name, its environment markers and its parent-process name can
//! all be produced by any command, so none of them may pick a policy. The
//! publisher signature of the running harness process can't be copied onto
//! another program. Only a harness listed here can be verified, and only on
//! macOS; every other harness and platform stays unverified.

/// `(harness, Developer ID team)`. The team is the `subject.OU` of the leaf
/// certificate that signs the harness's released executables.
const HARNESS_SIGNERS: &[(&str, &str)] = &[("devin", "83Z2LHX6XW")];

/// The team that signs `harness`, when Guard knows it.
fn publisher_team(harness: &str) -> Option<&'static str> {
    HARNESS_SIGNERS
        .iter()
        .find(|(name, _)| *name == harness)
        .map(|(_, team)| *team)
}

/// `true` only when process `pid` runs code signed by `harness`'s publisher.
pub(crate) fn signed_by_publisher(harness: &str, pid: i64) -> bool {
    publisher_team(harness).is_some_and(|team| {
        guard_contained_process::process_signer::process_signed_by_team(pid, team)
    })
}

#[cfg(test)]
mod tests {
    use super::{publisher_team, signed_by_publisher};

    #[test]
    fn only_a_listed_harness_has_a_publisher() {
        assert_eq!(publisher_team("devin"), Some("83Z2LHX6XW"));
        for harness in ["claude-code", "codex", "cursor", "omp", "pi", ""] {
            assert_eq!(publisher_team(harness), None, "{harness}");
        }
    }

    #[test]
    fn an_unsigned_or_unlisted_process_is_never_verified() {
        let me = i64::from(std::process::id());
        assert!(!signed_by_publisher("devin", me));
        assert!(!signed_by_publisher("codex", me));
        assert!(!signed_by_publisher("devin", 1));
    }
}
