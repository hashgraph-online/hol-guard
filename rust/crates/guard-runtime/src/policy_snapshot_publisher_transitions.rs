//! Compile the publisher's finite transitions once. A hook can sample the
//! current ACK, pending set and watcher atomically without a process call
//! under the barrier. No path, deadline or observation is cached here.

use guard_policy_snapshot::{DirectLaneEnvironmentV1, DirectLanePolicyIntegrityStateV1};
use serde_json::{json, Value};

pub(crate) const FEATURE: &str = "native-policy-publisher-transitions-v1";
pub(crate) const LANE_FEATURE: &str = "native-policy-direct-lane-binding-v3";
pub(crate) const FACTS_FEATURE: &str = "native-policy-optional-facts-v1";
const FACTS_SCHEMA: &str = "guard-policy-optional-facts.v1";
const LANE_SCHEMA: &str = "guard-policy-direct-lane-binding.v3";
const OPTIONAL_FIELDS: [&str; 3] = ["home_dir", "harness_postures", "contained_sink_command"];
pub(crate) const COMMAND: &str = "policy-publisher-transitions";
const SCHEMA: &str = "guard-policy-publisher-transitions.v1";

const KEY_FIELDS: [&str; 2] = ["integrity_key_b64", "integrity_key_id"];

pub(crate) fn hook_observation_transport() -> Value {
    let fields = [OPTIONAL_FIELDS.as_slice(), KEY_FIELDS.as_slice()].concat();
    json!({
        "feature": super::DIRECT_LANE_HOOK_OBSERVATIONS_FEATURE,
        "fields": fields,
        "requires": [super::DIRECT_LANE_OBSERVATIONS_FEATURE, super::DIRECT_LANE_HOOK_OBSERVATIONS_FEATURE],
        "required_flags": ["local_cli_block_rules", "evidence_drain"],
        "optional_flags": {
            "connector_setup_notice": ["connector_setup_notice", [true], true, null],
            "resident_activity": ["resident_activity", [true], true, null]
        },
        "projection": ["$replaced", [true], "legacy", ["$supported", [true], "inline", "legacy"]],
        "key_pair": KEY_FIELDS,
        "sorted_maps": ["harness_postures"],
        "limits": guard_policy_snapshot::direct_lane_hook_observation_limits(),
        "legacy": {"schema": FACTS_SCHEMA, "command": COMMAND, "feature": FACTS_FEATURE},
    })
}

fn tick([acked, renewal_due, requested, retry_ready]: [bool; 4]) -> &'static str {
    if acked && renewal_due {
        "renew"
    } else if (!acked || requested) && retry_ready {
        "publish"
    } else {
        "wait"
    }
}

fn wake(
    [acked, retry_before_poll, renewal_before_poll, renewal_before_retry]: [bool; 4],
) -> &'static str {
    if acked && renewal_before_poll && (!retry_before_poll || renewal_before_retry) {
        "renewal"
    } else if retry_before_poll {
        "retry"
    } else {
        "poll"
    }
}

fn registration([snapshot_allowed, acknowledged, settled_ancestor]: [bool; 3]) -> &'static str {
    if (snapshot_allowed && acknowledged) || settled_ancestor {
        "reuse"
    } else {
        "publish"
    }
}

fn cache([monitored, sampled, absent]: [bool; 3]) -> &'static str {
    if monitored && sampled && absent {
        "retain"
    } else {
        "invalidate"
    }
}

fn monitor([retainable, replaceable, same_sample, absent]: [bool; 4]) -> &'static str {
    if retainable && replaceable && same_sample && absent {
        "monitor"
    } else {
        "skip"
    }
}

fn table<const N: usize>(decide: fn([bool; N]) -> &'static str) -> Vec<Value> {
    (0..(1usize << N))
        .map(|index| {
            let facts = std::array::from_fn(|bit| index & (1 << bit) != 0);
            json!([facts.as_slice(), decide(facts)])
        })
        .collect()
}

#[path = "policy_workspace_binding.rs"]
mod binding;

const WORKSPACE_SCHEMA: &str = "guard-workspace-publication.v1";

// Registration probes run outside the barrier. Recheck membership after the
// probe so concurrent registration cannot duplicate or undo a publication.
fn register([tracked, deferred, publish]: [bool; 3]) -> &'static str {
    match (tracked, deferred, publish) {
        (true, true, true) => "promote",
        (true, _, _) => "unchanged",
        (false, _, true) => "queue",
        (false, _, false) => "defer",
    }
}

fn probe([tracked, deferred, acked, settled]: [bool; 4]) -> &'static str {
    if tracked && !deferred {
        "unchanged"
    } else if acked || settled {
        "scan"
    } else {
        "register"
    }
}

fn promote([deferred, closed]: [bool; 2]) -> &'static str {
    if deferred && !closed {
        "queue"
    } else {
        "unchanged"
    }
}

// Re-evaluate membership under the publisher barrier after any unlocked
// probe. A new ACK may have settled the workspace or replaced its owner.
fn read([tracked, pending, deferred, settled_only]: [bool; 4]) -> &'static str {
    match (tracked, pending, deferred, settled_only) {
        (true, false, _, _) => "snapshot",
        (true, true, true, false) => "verify",
        _ => "wait",
    }
}

// A registration hint is not a monitored sample. Neither an established-only
// reader nor a reader without a deadline can start a fresh filesystem probe.
fn coverage([established_only, monitored, budget]: [bool; 3]) -> &'static str {
    match (established_only, monitored, budget) {
        (true, false, _) => "wait",
        (false, _, true) => "probe_on_miss",
        _ => "cache",
    }
}

fn finish([reuse, may_probe, probed, answered]: [bool; 4]) -> &'static str {
    match (reuse, may_probe, probed, answered) {
        (true, _, _, _) => "snapshot",
        (_, _, true, true) => "promote",
        (_, true, false, _) => "probe",
        _ => "wait",
    }
}

// Project separately to keep the digest of the original v1 program stable
// for installed publishers that still negotiate it with this resident.
fn workspace_program() -> Value {
    json!({
        "schema": WORKSPACE_SCHEMA,
        "probe": table(probe),
        "register": table(register),
        "promote": table(promote),
        "read": table(read),
        "coverage": table(coverage),
        "finish": table(finish)
    })
}

const RECONCILE_SCHEMA: &str = "guard-direct-lane-reconcile.v1";

// The unreadable revision sentinel is numeric and needs a fresh publication.
fn revision([open, unchanged, numeric]: [bool; 3]) -> &'static str {
    match (open, unchanged, numeric) {
        (true, false, true) => "rebind",
        (true, false, false) => "close",
        _ => "retain",
    }
}

// An unreadable origin is transient. Learning an initially absent origin
// cannot invalidate a decision, but losing a bound one always does.
fn review([readable, origin_bound, same_origin, same_cwd]: [bool; 4]) -> &'static str {
    if readable && (!same_cwd || (origin_bound && !same_origin)) {
        "rebind"
    } else {
        "retain"
    }
}

fn refresh([windows, unchanged_stamp]: [bool; 2]) -> &'static str {
    if windows || !unchanged_stamp {
        "refresh"
    } else {
        "retain"
    }
}

fn view([bound, open, identical]: [bool; 3]) -> &'static str {
    if bound && open && !identical {
        "rebind"
    } else {
        "retain"
    }
}

const ENVIRONMENT: &str = "exact_action_environment";
const STATE: &str = "policy_integrity_state";
const DIGEST: &str = "exact_action_control_digest";

fn saved_fields(environment_valid: bool, lane: &Value) -> &'static [&'static str] {
    if !environment_valid {
        &[]
    } else if DirectLanePolicyIntegrityStateV1::accepts_observation(&lane[STATE], &lane[DIGEST]) {
        &[ENVIRONMENT, STATE, DIGEST]
    } else {
        &[ENVIRONMENT]
    }
}

/// Invalid optional capabilities defer only the operations that require them.
/// Never repair the input proof, ownership, or evidence fields here.
pub(super) fn normalize_optional_fields(lane: &mut Value) {
    let environment_valid =
        serde_json::from_value::<DirectLaneEnvironmentV1>(lane[ENVIRONMENT].clone())
            .is_ok_and(|environment| environment.is_valid());
    let retained = saved_fields(environment_valid, lane);
    if let Some(object) = lane.as_object_mut() {
        for key in [ENVIRONMENT, STATE, DIGEST] {
            if !retained.contains(&key) {
                object.remove(key);
            }
        }
    }
    for key in OPTIONAL_FIELDS {
        let Some(value) = lane.get(key) else {
            continue;
        };
        let candidate = json!({"inputs": [], "workspaces": [], (key): value});
        if value.is_null()
            || !serde_json::from_value::<guard_policy_snapshot::DirectLaneBindingV1>(candidate)
                .is_ok_and(|binding| binding.is_valid())
        {
            if let Some(object) = lane.as_object_mut() {
                object.remove(key);
            }
        }
    }
}

pub(crate) fn compile(bytes: &[u8]) -> Result<Value, String> {
    let request = crate::strict_json_value(bytes)?;
    if request["schema"] == FACTS_SCHEMA {
        let invalid = || "native_policy_publisher_transitions_invalid".to_owned();
        let absolute = request["single_root_absolute"]
            .as_bool()
            .ok_or_else(invalid)?;
        let mut facts = request["observations"].clone();
        if !facts.as_object().is_some_and(|map| {
            map.keys().all(|key| {
                OPTIONAL_FIELDS.contains(&key.as_str()) || KEY_FIELDS.contains(&key.as_str())
            })
        }) {
            return Err(invalid());
        }
        guard_policy_snapshot::normalize_direct_lane_hook_observations(&mut facts, absolute)
            .ok_or_else(invalid)?;
        let fields: Vec<_> = facts.as_object().ok_or_else(invalid)?.keys().collect();
        return Ok(json!({"schema": FACTS_SCHEMA, "fields": fields}));
    }
    // An earlier publisher takes an already normalized binding. Accept
    // observations only, before keys or consumer ownership are attached.
    if request["schema"] == LANE_SCHEMA {
        let lane = &request["observations"];
        if !request.as_object().is_some_and(|map| {
            map.keys()
                .all(|key| matches!(key.as_str(), "schema" | "observations" | "saved"))
        }) || !lane.as_object().is_some_and(|map| {
            map.keys().all(|key| {
                matches!(key.as_str(), "inputs" | "workspaces")
                    || OPTIONAL_FIELDS.contains(&key.as_str())
            })
        }) || !lane["inputs"].is_array()
            || !lane["workspaces"].is_array()
        {
            return Err("native_policy_publisher_transitions_invalid".into());
        }
        let binding = super::normalize_direct_lane(lane.clone());
        let saved = &request["saved"];
        let valid = serde_json::from_value::<Vec<(usize, usize, bool, bool, bool)>>(
            saved["entries"].clone(),
        )
        .is_ok_and(|entries| DirectLaneEnvironmentV1::valid_entries(entries.into_iter()));
        return Ok(json!({
            "schema": LANE_SCHEMA, "binding": binding, "saved_fields": saved_fields(valid, saved)
        }));
    }
    if request == json!({"schema": RECONCILE_SCHEMA}) {
        return Ok(json!({
            "schema": RECONCILE_SCHEMA,
            "revision": table(revision),
            "review": table(review),
            "refresh": table(refresh),
            "view": table(view)
        }));
    }
    if request == json!({"schema": binding::SCHEMA}) {
        return Ok(binding::program());
    }
    if request == json!({"schema": WORKSPACE_SCHEMA}) {
        return Ok(workspace_program());
    }
    if request != json!({"schema":SCHEMA}) {
        return Err("native_policy_publisher_transitions_invalid".into());
    }
    Ok(json!({
        "schema": SCHEMA,
        "tick": table(tick),
        "wake": table(wake),
        "registration": table(registration),
        "cache": table(cache),
        "monitor": table(monitor),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saved_fields_need_a_complete_row_and_a_coherent_environment() {
        let row = json!({
            "backend":"file", "cutover_complete":true, "degraded_reasons":[],
            "enforcement":"enforce", "generation":null, "key_id":null, "mode":"protected"
        });
        let mut request = json!({
            "schema": LANE_SCHEMA,
            "observations":{"inputs":[], "workspaces":[]},
            "saved":{"entries":[[4, 9, false, false, false]], (STATE):row, (DIGEST):"digest"}
        });
        let run = |value: &Value| compile(&serde_json::to_vec(value).unwrap()).unwrap();
        let answer = run(&request);
        assert_eq!(answer["saved_fields"], json!([ENVIRONMENT, STATE, DIGEST]));
        assert!(!answer.to_string().contains("protected"));
        let mut lane = json!({(ENVIRONMENT):{"PATH":"/bin"}, (STATE):row, (DIGEST):"digest"});
        normalize_optional_fields(&mut lane);
        assert_eq!(lane[STATE], row);
        for field in ["generation", "key_id"] {
            let mut partial = row.clone();
            partial.as_object_mut().unwrap().remove(field);
            request["saved"][STATE] = partial.clone();
            assert_eq!(run(&request)["saved_fields"], json!([ENVIRONMENT]));
            lane[STATE] = partial;
            lane[DIGEST] = json!("digest");
            normalize_optional_fields(&mut lane);
            assert_eq!(lane, json!({(ENVIRONMENT):{"PATH":"/bin"}}));
        }
        request["saved"][STATE] = row.clone();
        request["saved"]["entries"] = json!([[4, 262141, false, false, false]]);
        assert_eq!(run(&request)["saved_fields"], json!([]));
        lane = json!({(ENVIRONMENT):{"A=B":"x"}, (STATE):row, (DIGEST):"digest"});
        normalize_optional_fields(&mut lane);
        assert_eq!(lane, json!({}));
    }

    #[test]
    fn older_publishers_use_the_same_lane_normalizer_without_accepting_authority() {
        let root = std::env::temp_dir();
        let file = json!({"path": root.join("policy.toml"), "stat": null});
        let mut request = json!({
            "schema": LANE_SCHEMA,
            "observations": {
                "inputs": [file, {"path": root.join("guard.db"), "stat": null}],
                "workspaces": [root, "relative", root],
            }
        });
        let run = |value: &Value| compile(&serde_json::to_vec(value).unwrap());
        assert_eq!(
            run(&request).unwrap()["binding"],
            json!({"inputs":[file], "workspaces":[root]})
        );
        request["observations"]["home_dir"] = json!(root);
        request["observations"]["harness_postures"] = json!({"host":"unknown"});
        request["observations"]["contained_sink_command"] = json!(["relative"]);
        assert_eq!(
            run(&request).unwrap()["binding"],
            json!({"inputs":[file], "workspaces":[root], "home_dir":root})
        );
        request["observations"]["inputs"] = json!([file, file]);
        assert_eq!(run(&request).unwrap()["binding"], Value::Null);
        request["observations"]["evidence_drain"] = json!(true);
        assert!(run(&request).is_err());
    }

    #[test]
    fn reconcile_program_preserves_transient_reads_and_closes_unreadable_rules() {
        let packaged: Value = serde_json::from_str(include_str!(
            "../../../../src/codex_plugin_scanner/guard/contracts/direct-lane-reconcile.v1.json"
        ))
        .unwrap();
        let request = br#"{"schema":"guard-direct-lane-reconcile.v1"}"#;
        assert_eq!(compile(request).unwrap(), packaged);
        assert_eq!(revision([true, false, false]), "close");
        assert_eq!(revision([true, false, true]), "rebind");
        assert_eq!(review([false, true, false, false]), "retain");
        assert_eq!(review([true, false, false, true]), "retain");
        assert_eq!(review([true, true, false, true]), "rebind");
        assert_eq!(refresh([true, true]), "refresh");
        assert_eq!(view([true, true, false]), "rebind");
    }

    #[test]
    fn packaged_registration_rechecks_membership_after_a_probe() {
        let packaged: Value = serde_json::from_str(include_str!(
            "../../../../src/codex_plugin_scanner/guard/contracts/workspace-publication.v1.json"
        ))
        .unwrap();
        let request = br#"{"schema":"guard-workspace-publication.v1"}"#;
        assert_eq!(compile(request).unwrap(), packaged);
        assert_eq!(probe([false, false, true, false]), "scan");
        assert_eq!(register([true, false, true]), "unchanged");
        assert_eq!(register([true, true, false]), "unchanged");
        assert_eq!(register([true, true, true]), "promote");
        assert_eq!(promote([true, true]), "unchanged");
        assert_eq!(promote([true, false]), "queue");
        assert!(compile(br#"{"schema":"guard-workspace-publication.v1","tracked":true}"#).is_err());
    }

    #[test]
    fn coverage_rechecks_the_live_owner_before_using_an_unlocked_observation() {
        assert_eq!(read([false, false, true, false]), "wait");
        assert_eq!(read([true, true, false, false]), "wait");
        assert_eq!(read([true, true, true, true]), "wait");
        assert_eq!(read([true, false, false, true]), "snapshot");
        assert_eq!(coverage([true, false, true]), "wait");
        assert_eq!(coverage([true, true, true]), "cache");
        assert_eq!(finish([false, true, false, false]), "probe");
        assert_eq!(finish([false, true, true, false]), "wait");
        assert_eq!(finish([false, true, true, true]), "promote");
        assert_eq!(finish([true, true, true, false]), "snapshot");
    }

    #[test]
    fn wake_uses_earliest_eligible_timer() {
        for acked in [false, true] {
            for retry in [0, 1, 2, 3, usize::MAX] {
                for renewal in [0, 1, 2, 3, usize::MAX] {
                    let poll = 2;
                    let timer = wake([acked, retry < poll, renewal < poll, renewal < retry]);
                    let delay = match timer {
                        "retry" => retry,
                        "renewal" if acked => renewal,
                        "poll" => poll,
                        _ => panic!("ineligible wake timer"),
                    };
                    let expected = if acked {
                        poll.min(retry).min(renewal)
                    } else {
                        poll.min(retry)
                    };
                    assert_eq!(delay, expected);
                }
            }
        }
    }

    #[test]
    fn renewal_supersedes_backoff_but_an_unacknowledged_retry_waits() {
        assert_eq!(tick([true, true, false, false]), "renew");
        assert_eq!(tick([false, true, true, false]), "wait");
        assert_eq!(tick([false, false, false, true]), "publish");
        assert_eq!(tick([true, false, false, true]), "wait");
        assert_eq!(tick([true, false, true, true]), "publish");
    }

    #[test]
    fn only_live_bases_and_unchanged_samples_can_cover_a_workspace() {
        assert_eq!(registration([false, true, false]), "publish");
        assert_eq!(registration([true, false, false]), "publish");
        assert_eq!(registration([false, false, true]), "reuse");
        assert_eq!(registration([true, true, false]), "reuse");
        assert_eq!(cache([false, false, false]), "invalidate");
        assert_eq!(cache([false, true, true]), "invalidate");
        assert_eq!(cache([true, false, true]), "invalidate");
        assert_eq!(cache([true, true, false]), "invalidate");
        assert_eq!(cache([true, true, true]), "retain");
        assert_eq!(monitor([true; 4]), "monitor");
        for bit in 0..4 {
            let mut facts = [true; 4];
            facts[bit] = false;
            assert_eq!(monitor(facts), "skip");
        }
    }

    #[test]
    fn transitions_are_complete_and_do_not_accept_caller_policy() {
        let result = compile(&serde_json::to_vec(&json!({"schema":SCHEMA})).unwrap()).unwrap();
        for (key, size) in [
            ("tick", 16),
            ("wake", 16),
            ("registration", 8),
            ("cache", 8),
            ("monitor", 16),
        ] {
            assert_eq!(result[key].as_array().unwrap().len(), size);
        }
        assert!(
            compile(br#"{"schema":"guard-policy-publisher-transitions.v1","acked":true}"#).is_err()
        );
    }
}
