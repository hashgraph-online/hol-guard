//! Session paths for the approval center's effect screens.

/// The approval center's effect, grant and presence screens: six reads and
/// the answers given on them. Each answer still needs its own proof.
pub(super) fn effect_session_path(method: &str, path: &str) -> bool {
    const READS: [&str; 6] = [
        "/v1/effects/reviews",
        "/v1/effects/sessions",
        "/v1/effects/policy",
        "/v1/effects/decisions",
        "/v1/effects/grants",
        "/v1/presence/devices",
    ];
    const ANSWERS: [&str; 9] = [
        "/v1/effects/reviews/decision",
        "/v1/effects/reviews/challenge",
        "/v1/effects/decisions/remove",
        "/v1/effects/grants/challenge",
        "/v1/effects/grants/issue",
        "/v1/effects/grants/revoke",
        "/v1/presence/devices/enroll",
        "/v1/presence/devices/enroll/challenge",
        "/v1/presence/devices/revoke",
    ];
    match method {
        "GET" => READS.contains(&path),
        "POST" => ANSWERS.contains(&path),
        _ => false,
    }
}
