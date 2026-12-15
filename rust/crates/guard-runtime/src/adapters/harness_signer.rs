//! The signing identity of each harness executable Guard can verify.
//!
//! A harness's name, its environment markers and its parent-process name can
//! all be produced by any command, so none of them may pick a policy. The
//! publisher signature of the running harness process can't be copied onto
//! another program. Only a harness listed here can be verified, and only on
//! macOS; every other harness and platform stays unverified.

/// `(harness, signing identifier, Developer ID team)`. The identifier names
/// the harness's command-line executable, so another program from the same
/// publisher is not accepted. The team is the `subject.OU` of the leaf
/// certificate that signs it.
const HARNESS_SIGNERS: &[(&str, &str, &str)] = &[
    ("claude-code", "com.anthropic.claude-code", "Q6L2SF6YDW"),
    ("codex", "codex", "2DC432GLL2"),
    ("devin", "devin", "83Z2LHX6XW"),
];

/// The signing identifier and team of `harness`, when Guard knows them.
fn signing_identity(harness: &str) -> Option<(&'static str, &'static str)> {
    HARNESS_SIGNERS
        .iter()
        .find(|(name, _, _)| *name == harness)
        .map(|(_, identifier, team)| (*identifier, *team))
}

/// `true` only when process `pid` runs `harness`'s own signed executable.
pub(crate) fn signed_by_publisher(harness: &str, pid: i64) -> bool {
    signing_identity(harness).is_some_and(|(identifier, team)| {
        guard_contained_process::process_signer::process_signed_as(pid, identifier, team)
    })
}

#[cfg(test)]
mod tests {
    use super::{signed_by_publisher, signing_identity};

    #[test]
    fn only_a_listed_harness_has_a_signing_identity() {
        assert_eq!(signing_identity("devin"), Some(("devin", "83Z2LHX6XW")));
        assert_eq!(
            signing_identity("claude-code"),
            Some(("com.anthropic.claude-code", "Q6L2SF6YDW"))
        );
        assert_eq!(signing_identity("codex"), Some(("codex", "2DC432GLL2")));
        for harness in ["cursor", "omp", "pi", "zcode", "opencode", ""] {
            assert_eq!(signing_identity(harness), None, "{harness}");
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
