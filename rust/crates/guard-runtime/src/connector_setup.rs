//! A local connector Guard has not been set up for on this device.
//!
//! A command review that is due only to Guard not recognising the local CLI
//! it launches is a setup decision, not a per-action one. Such reviews are
//! still queued, but under one `connector:<identity_hash>:<action>` group per
//! connector, so the Inbox can show one setup card over every call waiting on
//! it. Identical actions from one launch directory share a group id and merge
//! (`dedupe_count`); distinct actions, or the same command from another
//! directory, keep their own rows, so grouping reduces cards, not evidence.

use guard_contracts::{LocalCliHookRequestV1, LocalCliIdentitySourceV1};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::approval_queue_identity_op::normalize_command_identity;
use crate::local_cli_hook_op::Launch;

/// The reason code an agent and the Inbox see for a connector setup review.
pub(crate) const CONNECTOR_SETUP_REQUIRED: &str = "connector_setup_required";

/// Review reason codes that mean only "Guard does not recognise this command":
/// the generic review, and that same review when the workspace sandbox could
/// not run the program. Any other code carries a risk signal and keeps its
/// per-action review.
pub(crate) const NON_RECOGNITION_REASON_CODES: [&str; 2] = [
    "native_command_review_required",
    "native_workspace_containment_executable_outside_roots",
];

/// Whether an allowed grant may lift a review with `reason_code` to `allow`:
/// a review due only to non-recognition, including the one the workspace
/// sandbox leaves when the program lives outside its executable roots. The
/// grant names that program, so it answers the only question either review
/// asks. A known-vulnerable runtime review over nothing else lifts too: the
/// user allowed the script under every runtime that runs it. Every other
/// review keeps its risk signal. The CLI hook names no
/// reason: it settles the grant against the native floor afterwards, so its
/// review keeps lifting as before.
pub(crate) fn grant_lifts(reason_code: Option<&str>) -> bool {
    reason_code.is_none_or(grant_answers)
}

/// Whether an allowed grant answers a review with `reason_code`: one due to
/// non-recognition, or a known-vulnerable runtime held over nothing else
/// ([`crate::runtime_known_vulnerable::grant_answers`]).
pub(crate) fn grant_answers_review(reason_code: Option<&str>) -> bool {
    reason_code.is_some_and(grant_answers)
}

fn grant_answers(code: &str) -> bool {
    NON_RECOGNITION_REASON_CODES.contains(&code)
        || crate::runtime_known_vulnerable::grant_answers(code)
}

/// The connector field set, only to `true`, when the user allowed an earlier
/// version of the file: the agent is told the file changed, not that the CLI
/// was never set up.
pub(crate) const ALLOWED_EARLIER_VERSION: &str = "allowed_earlier_version";

/// Hex digits of the action digest in a connector group id.
const ACTION_DIGEST_HEX: usize = 16;

/// Whether `reason_code` is a review due only to non-recognition.
pub(crate) fn is_non_recognition(reason_code: Option<&str>) -> bool {
    reason_code.is_some_and(|code| NON_RECOGNITION_REASON_CODES.contains(&code))
}

/// `connector:<identity_hash>:<action digest>` for one command of a connector.
/// The digest binds the launch directory as well as the command: relative
/// paths and the working tree make the same text a different action elsewhere.
pub(crate) fn queue_group_id(identity_hash: &str, cwd: &str, command: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(cwd.as_bytes());
    hasher.update([0u8]);
    hasher.update(normalize_command_identity(command).as_bytes());
    let action = hex::encode(hasher.finalize());
    format!("connector:{identity_hash}:{}", &action[..ACTION_DIGEST_HEX])
}

/// The connector payload when this device has never decided on `launch`; a
/// store that cannot answer leaves the review as it was.
pub(crate) fn for_launch(request: &LocalCliHookRequestV1, launch: &Launch) -> Option<Value> {
    crate::local_cli_grant_op::grant_unset(
        &request.guard_home,
        &launch.cli_id,
        &launch.identity_hash,
        &launch.source,
    )
    .ok()
    .flatten()
    .map(|undecided| {
        let mut connector = payload(
            &launch.cli_id,
            &launch.identity_hash,
            &launch.name,
            &launch.source,
            &request.cwd,
            &request.command,
        );
        if undecided == crate::local_cli_grant_op::Undecided::AllowedEarlierVersion {
            connector[ALLOWED_EARLIER_VERSION] = Value::Bool(true);
        }
        connector
    })
}

/// The connector payload only when the user allowed an earlier version of
/// `launch`; a CLI this device never decided names none.
pub(crate) fn for_changed_launch(
    request: &LocalCliHookRequestV1,
    launch: &Launch,
) -> Option<Value> {
    for_launch(request, launch)
        .filter(|connector| connector.get(ALLOWED_EARLIER_VERSION) == Some(&Value::Bool(true)))
}

/// Whether `group` is a bare `connector:<identity_hash>` marker, which the
/// queue completes with the row's own action digest.
pub(crate) fn is_connector_marker(group: &str) -> bool {
    group.strip_prefix("connector:").is_some_and(|hash| {
        hash.len() == 64
            && hash
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

/// `<marker>:<action digest>` for a row whose default group id is `default_group`.
pub(crate) fn action_group_id(marker: &str, default_group: &str) -> String {
    let action = hex::encode(Sha256::digest(default_group.as_bytes()));
    format!("{marker}:{}", &action[..ACTION_DIGEST_HEX])
}

/// The surface a connector's setup review names: only a `package.json`
/// script is a package script. A script file or executable the agent runs is
/// a local CLI, whatever its extension.
fn surface(source: &LocalCliIdentitySourceV1) -> &'static str {
    match source {
        LocalCliIdentitySourceV1::PackageJson { .. } => "package-scripts",
        _ => "cli",
    }
}

/// The connector a hook review is waiting on, as `LocalCliHook` returns it.
pub(crate) fn payload(
    cli_id: &str,
    identity_hash: &str,
    name: &str,
    source: &LocalCliIdentitySourceV1,
    cwd: &str,
    command: &str,
) -> Value {
    json!({
        "cli_id": cli_id,
        "identity_hash": identity_hash,
        "name": name,
        "surface": surface(source),
        "queue_group_id": queue_group_id(identity_hash, cwd, command),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identical_actions_share_a_group_and_distinct_actions_do_not() {
        let hash = "a".repeat(64);
        let first = queue_group_id(&hash, "/work/a", "lanectl status");
        assert_eq!(first, queue_group_id(&hash, "/work/a", "lanectl   status"));
        assert_ne!(first, queue_group_id(&hash, "/work/a", "lanectl ping"));
        assert_ne!(first, queue_group_id(&hash, "/work/b", "lanectl status"));
        assert!(first.starts_with(&format!("connector:{hash}:")));
        assert_eq!(first.len(), "connector:".len() + 64 + 1 + ACTION_DIGEST_HEX);
    }

    /// Pins `queue_group_id` to the shared vectors, so stored connector
    /// groups keep their ids across releases.
    #[test]
    fn group_ids_match_the_shared_vectors() {
        let vectors: Value = serde_json::from_str(include_str!(
            "../testdata/connector_setup/connector_group_vectors.json"
        ))
        .unwrap();
        assert_eq!(vectors["schema"], "hol-guard.connector-group-vectors.v1");
        let rows = vectors["vectors"].as_array().unwrap();
        assert!(rows.len() >= 10);
        for row in rows {
            let (hash, cwd, command) = (
                row["identity_hash"].as_str().unwrap(),
                row["cwd"].as_str().unwrap(),
                row["command"].as_str().unwrap(),
            );
            assert_eq!(
                queue_group_id(hash, cwd, command),
                row["queue_group_id"].as_str().unwrap(),
                "{command:?}"
            );
        }
    }

    #[test]
    fn only_the_generic_review_is_non_recognition() {
        assert!(is_non_recognition(Some("native_command_review_required")));
        assert!(is_non_recognition(Some(
            "native_workspace_containment_executable_outside_roots"
        )));
        for code in [
            "native_workspace_containment_required",
            "native_network_review",
            "native_package_review",
            "native_sensitive_access_review",
            "",
        ] {
            assert!(!is_non_recognition(Some(code)), "{code}");
        }
        assert!(!is_non_recognition(None));
    }

    #[test]
    fn an_allowed_grant_lifts_only_a_review_due_to_non_recognition() {
        // The outside-roots review asks the question the grant answers, so
        // it lifts like the generic review rather than running the allowed
        // program in a sandbox with no network or home reads.
        assert!(grant_lifts(Some("native_command_review_required")));
        // A recognized rustfmt proxy does not prove the toolchain it would
        // select or install. The user may approve this individual action,
        // but recognising the executable cannot settle that risk.
        let selector = Some("native_rustfmt_toolchain_selector_review");
        assert!(!is_non_recognition(selector));
        assert!(!grant_lifts(selector));
        assert!(!grant_answers_review(selector));
        let mixed_rewrite = Some("native_rustfmt_mixed_rewrite_review");
        assert!(!is_non_recognition(mixed_rewrite));
        assert!(!grant_lifts(mixed_rewrite));
        assert!(!grant_answers_review(mixed_rewrite));
        assert!(grant_lifts(Some(
            "native_workspace_containment_executable_outside_roots"
        )));
        assert!(grant_lifts(None));
        // A known-vulnerable runtime over nothing else: the user allowed the
        // script under every runtime that runs it.
        assert!(grant_lifts(Some("native_runtime_known_vulnerable")));
        assert!(grant_answers_review(Some(
            "native_runtime_known_vulnerable"
        )));
        assert!(!grant_answers_review(None));
        for code in [
            "native_workspace_containment_required",
            "native_network_review",
            "native_sensitive_access_review",
            "native_runtime_known_vulnerable_with_review",
            "native_runtime_known_vulnerable_observed",
            "",
        ] {
            assert!(!grant_lifts(Some(code)), "{code}");
            assert!(!grant_answers_review(Some(code)), "{code}");
        }
    }

    #[test]
    fn only_a_bare_lowercase_marker_is_completed_per_action() {
        let marker = format!("connector:{}", "a".repeat(64));
        assert!(is_connector_marker(&marker));
        for rejected in [
            format!("connector:{}", "A".repeat(64)),
            format!("connector:{}", "a".repeat(63)),
            format!("{marker}:0123456789abcdef"),
            "approval-group:v1:abc".to_owned(),
        ] {
            assert!(!is_connector_marker(&rejected), "{rejected}");
        }
        let first = action_group_id(&marker, "approval-group:v1:one");
        assert_eq!(first, action_group_id(&marker, "approval-group:v1:one"));
        assert_ne!(first, action_group_id(&marker, "approval-group:v1:two"));
        assert_eq!(first.len(), marker.len() + 1 + ACTION_DIGEST_HEX);
    }

    #[test]
    fn only_a_package_json_script_is_a_package_script() {
        let manifest = LocalCliIdentitySourceV1::PackageJson {
            manifest_path: "/work/package.json".to_owned(),
            content_sha256: "a".repeat(64),
            package_name: "app".to_owned(),
        };
        let surface_of = |source: &LocalCliIdentitySourceV1| {
            payload(
                "local-cli.x",
                "b",
                "build",
                source,
                "/work",
                "npm run build",
            )["surface"]
                .as_str()
                .unwrap()
                .to_owned()
        };
        assert_eq!(surface_of(&manifest), "package-scripts");
        // A script file the agent wrote and ran (`node /tmp/d/index.js`) is not one.
        let script = LocalCliIdentitySourceV1::Script {
            entrypoint: json!({"kind": "direct-script", "path": "/tmp/d/index.js"}),
        };
        assert_eq!(surface_of(&script), "cli");
        let executable = LocalCliIdentitySourceV1::Executable {
            executable: Value::Null,
            name: "lanectl".to_owned(),
        };
        assert_eq!(surface_of(&executable), "cli");
        let local_bin = LocalCliIdentitySourceV1::RunnerLocalBin {
            name: "tsc".to_owned(),
            package_name: "typescript".to_owned(),
            local_bin: Value::Null,
        };
        assert_eq!(surface_of(&local_bin), "cli");
        let registry = LocalCliIdentitySourceV1::RegistryPackage {
            name: "wrangler".to_owned(),
            package_name: "wrangler".to_owned(),
        };
        assert_eq!(surface_of(&registry), "cli");
    }
}

#[cfg(test)]
#[path = "connector_setup_render_tests.rs"]
mod render_tests;
