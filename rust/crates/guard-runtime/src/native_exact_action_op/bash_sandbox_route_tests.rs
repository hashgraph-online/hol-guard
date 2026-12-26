//! When a call the native check placed in the workspace sandbox stays there.

use crate::native_exact_action_op::bash_delivery::require_owner;
use crate::policy_enforcement::AdmittedPolicySnapshot;
use guard_contracts::{GuardHookEnvelopeV2, PreToolResultV1, NATIVE_BASH_DELIVERY_REASON};
use serde_json::json;

/// `envelope` carries a proven host and `DYLD_LIBRARY_PATH`.
pub(super) fn check(
    envelope: &GuardHookEnvelopeV2,
    current: &AdmittedPolicySnapshot,
    decision: &PreToolResultV1,
) {
    // A script the native check already placed in the workspace sandbox stays
    // there under a loader search path, which the sandbox never passes on.
    let mut contained = decision.clone();
    contained.decision = "deny".into();
    contained.minimum_action = "sandbox-required".into();
    contained.policy_action = "sandbox-required".into();
    contained.reason_code = "native_workspace_containment_required".into();
    let route = |envelope: &GuardHookEnvelopeV2, answer: &PreToolResultV1| {
        require_owner(envelope, Some(current), answer.clone())
    };
    assert_eq!(route(envelope, &contained), contained);
    // Without one, the owner can bind the script and still takes the call.
    let mut plain = envelope.clone();
    let names = |envelope: &mut GuardHookEnvelopeV2, name: &str| {
        let environment = envelope.source.execution_environment.as_mut().unwrap();
        environment
            .environment_names
            .retain(|held| held != "DYLD_LIBRARY_PATH");
        if !name.is_empty() {
            environment.environment_names.push(name.into());
        }
    };
    names(&mut plain, "");
    assert_eq!(
        route(&plain, &contained).reason_code,
        NATIVE_BASH_DELIVERY_REASON
    );
    for search_path in [
        "LD_LIBRARY_PATH",
        "DYLD_FRAMEWORK_PATH",
        "DYLD_FALLBACK_LIBRARY_PATH",
        "DYLD_FALLBACK_FRAMEWORK_PATH",
        "DYLD_VERSIONED_LIBRARY_PATH",
        "DYLD_VERSIONED_FRAMEWORK_PATH",
    ] {
        let mut searching = envelope.clone();
        names(&mut searching, search_path);
        assert_eq!(route(&searching, &contained), contained, "{search_path}");
    }
    // Any other loader variable is not a search path.
    for other in ["LD_DEBUG", "DYLD_PRINT_LIBRARIES", "DYLD_ROOT_PATH"] {
        let mut unlisted = envelope.clone();
        names(&mut unlisted, other);
        assert_eq!(
            route(&unlisted, &contained).minimum_action,
            "block",
            "{other}"
        );
        unlisted
            .source
            .execution_environment
            .as_mut()
            .unwrap()
            .environment_names
            .push("DYLD_LIBRARY_PATH".into());
        assert_eq!(
            route(&unlisted, &contained).minimum_action,
            "block",
            "{other} beside a recognized search path"
        );
    }
    // A host the owner does not know, a variable that loads code, a review and
    // any other sandbox answer all keep the owner's refusal.
    let mut unknown_host = envelope.clone();
    unknown_host.raw_payload["guard_bound_bash_host"]["host"] = json!("unsupported-host");
    assert_eq!(route(&unknown_host, &contained).minimum_action, "block");
    for injecting in [
        "DYLD_INSERT_LIBRARIES",
        "LD_PRELOAD",
        "LD_AUDIT",
        "BASH_ENV",
        "BASH_FUNC_ls%%",
    ] {
        let mut injected = envelope.clone();
        names(&mut injected, injecting);
        assert_eq!(
            route(&injected, &contained).minimum_action,
            "block",
            "{injecting}"
        );
        let environment = injected.source.execution_environment.as_mut().unwrap();
        environment
            .environment_names
            .push("DYLD_LIBRARY_PATH".into());
        assert_eq!(
            route(&injected, &contained).minimum_action,
            "block",
            "{injecting} beside a loader search path"
        );
    }
    let mut review = decision.clone();
    review.minimum_action = "review".into();
    review.policy_action = "review".into();
    assert_eq!(route(envelope, &review).minimum_action, "block");
    let mut other = contained.clone();
    other.reason_code = "another_sandbox_reason".into();
    assert_eq!(route(envelope, &other).minimum_action, "block");
    let mut stopped = contained.clone();
    stopped.minimum_action = "block".into();
    assert_eq!(route(envelope, &stopped), stopped);
}
