//! Resident `windows_private_state` operation: the `windows-private-state
//! --stdin` reads, writes, deletes and directory repairs, answered inside the
//! resident so a daemon worker that already holds a resident client starts no
//! process per owner-private state op.
//!
//! The same held directory handles and owner/DACL checks run. Only paths
//! inside the resident's own Guard home are served: the dispatcher pins
//! `guard_home` to the resident's home first, and the directory and private
//! root must lie under it. The file op's answer, including its operational
//! failure code, comes back under `answer`; a frame without this schema is a
//! resident or transport failure, after which the client starts the one-shot
//! command instead.

use serde::Deserialize;
use serde_json::{json, Value};

use super::{answer, is_absolute, is_within, Request, SystemStore};

pub(crate) const FEATURE: &str = "native-windows-private-state-resident-v1";
const SCHEMA: &str = "windows-private-state-resident.v1";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ResidentRequest {
    pub(crate) guard_home: String,
    state: Request,
}

pub(crate) fn evaluate(
    request: &ResidentRequest,
    _policy_store: &crate::policy_store::PolicySnapshotStore,
) -> Result<Vec<u8>, String> {
    evaluate_with(request, |state| {
        if state.op == "prune_stopped_direct_lane_ack" {
            // A live worker can need this resident to withdraw its own ACK.
            // Only the one-shot command may wait for that worker.
            return Err(super::invalid());
        }
        #[cfg(windows)]
        if is_ack_mutation(&request.guard_home, state) {
            return mutate_ack(&request.guard_home, state, _policy_store);
        }
        answer(state, &SystemStore)
    })
}

fn evaluate_with(
    request: &ResidentRequest,
    apply: impl FnOnce(&Request) -> Result<Value, String>,
) -> Result<Vec<u8>, String> {
    let home = request.guard_home.as_str();
    let state = &request.state;
    let inside = |path: &str| is_absolute(path) && is_within(path, home);
    if !is_absolute(home)
        || !inside(&state.directory)
        || state
            .private_root
            .as_deref()
            .is_some_and(|root| !inside(root))
    {
        return Err("native_windows_private_state_outside_guard_home".to_owned());
    }
    let answer = apply(state).unwrap_or_else(|code| json!({ "error": code }));
    serde_json::to_vec(&json!({ "schema": SCHEMA, "answer": answer }))
        .map_err(|_| "windows_private_state_response_encode_failed".to_owned())
}

#[cfg(windows)]
fn is_ack_mutation(home: &str, state: &Request) -> bool {
    use crate::policy_store::policy_store_direct_lane::{
        DIRECT_LANE_ACK_DIRECTORY, DIRECT_LANE_ACK_FILE_NAME,
    };
    matches!(
        state.op.as_str(),
        "write" | "delete" | "delete_if_content" | "withdraw_direct_lane_ack"
    ) && state
        .name
        .as_deref()
        .is_some_and(|name| name.eq_ignore_ascii_case(DIRECT_LANE_ACK_FILE_NAME))
        && super::fold(&state.directory)
            == format!(
                r"{}\native-runtime\{DIRECT_LANE_ACK_DIRECTORY}",
                super::fold(home)
            )
}

#[cfg(windows)]
fn mutate_ack(
    home: &str,
    state: &Request,
    store: &crate::policy_store::PolicySnapshotStore,
) -> Result<Value, String> {
    use crate::policy_store::policy_store_direct_lane::DIRECT_LANE_ACK_MAX_BYTES;
    use base64::Engine;

    let bytes = state
        .content_b64
        .as_ref()
        .filter(|text| text.len() <= (DIRECT_LANE_ACK_MAX_BYTES as usize).div_ceil(3) * 4)
        .and_then(|text| base64::engine::general_purpose::STANDARD.decode(text).ok())
        .filter(|bytes| !bytes.is_empty() && bytes.len() <= DIRECT_LANE_ACK_MAX_BYTES as usize);
    let withdraw = state.op == "withdraw_direct_lane_ack";
    let publication = if withdraw {
        if state.schema != super::SCHEMA
            || state.private_root.as_deref().map(super::fold) != Some(super::fold(home))
            || match state.content_b64 {
                Some(_) => !bytes
                    .as_ref()
                    .is_some_and(|expected| state.maximum_bytes == Some(expected.len() as u64)),
                None => state.maximum_bytes.is_some(),
            }
        {
            return Err(super::invalid());
        }
        Some(
            state
                .evidence_publication
                .as_deref()
                .filter(|id| guard_policy_snapshot::WorkspaceReadinessLease::valid_publication(id))
                .ok_or_else(super::invalid)?,
        )
    } else {
        None
    };
    store.mutate_windows_evidence_ack(bytes.as_deref(), state.op == "write", publication, || {
        if withdraw {
            let mut compare = state.clone();
            compare.op = "delete_if_content".to_owned();
            compare.evidence_publication = None;
            answer(&compare, &SystemStore)
        } else {
            answer(state, &SystemStore)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::windows_private_state::PrivateStore;
    use std::cell::RefCell;

    #[derive(Default)]
    struct Recorder {
        calls: RefCell<Vec<String>>,
    }

    impl PrivateStore for Recorder {
        fn read(
            &self,
            directory: &str,
            name: &str,
            _: u64,
            _: Option<&str>,
        ) -> Result<Option<Vec<u8>>, String> {
            self.calls
                .borrow_mut()
                .push(format!("read {directory} {name}"));
            Ok(Some(b"{}".to_vec()))
        }

        fn write(&self, directory: &str, name: &str, _: &[u8], _: &str) -> Result<(), String> {
            self.calls
                .borrow_mut()
                .push(format!("write {directory} {name}"));
            Ok(())
        }

        fn delete(
            &self,
            directory: &str,
            name: &str,
            _: &str,
            _: Option<&[u8]>,
        ) -> Result<bool, String> {
            self.calls
                .borrow_mut()
                .push(format!("delete {directory} {name}"));
            Err("native_resident_windows_access_denied".to_owned())
        }

        fn ensure(&self, directory: &str, _: &str) -> Result<(), String> {
            self.calls.borrow_mut().push(format!("ensure {directory}"));
            Ok(())
        }
    }

    fn request(state: Value) -> ResidentRequest {
        serde_json::from_value(
            json!({ "guard_home": r"C:\Users\guard\.hol-guard", "state": state }),
        )
        .unwrap()
    }

    fn evaluated(state: Value, store: &Recorder) -> Result<Value, String> {
        evaluate_with(&request(state), |request| answer(request, store))
            .map(|bytes| serde_json::from_slice(&bytes).unwrap())
    }

    #[test]
    fn answers_file_ops_inside_the_guard_home_under_the_resident_schema() {
        let store = Recorder::default();
        let read = evaluated(
            json!({
                "schema": "windows-private-state.v1", "op": "read",
                "directory": r"C:\Users\guard\.hol-guard\native-runtime", "name": "a.json",
                "private_root": r"C:\Users\guard\.hol-guard", "maximum_bytes": 8,
            }),
            &store,
        )
        .unwrap();
        assert_eq!(
            read,
            json!({ "schema": SCHEMA, "answer": { "content_b64": "e30=" } })
        );
        let ensure = evaluated(
            json!({
                "schema": "windows-private-state.v1", "op": "ensure",
                "directory": r"c:/users/guard/.hol-guard",
            }),
            &store,
        )
        .unwrap();
        assert_eq!(ensure["answer"], json!({ "ensured": true }));
        assert_eq!(
            store.calls.borrow().as_slice(),
            [
                r"read C:\Users\guard\.hol-guard\native-runtime a.json",
                "ensure c:/users/guard/.hol-guard",
            ]
        );
    }

    #[test]
    fn operational_failures_stay_inside_the_answer() {
        let store = Recorder::default();
        let deleted = evaluated(
            json!({
                "schema": "windows-private-state.v1", "op": "delete",
                "directory": r"C:\Users\guard\.hol-guard\native-runtime\direct-lane", "name": "ack.json",
                "private_root": r"C:\Users\guard\.hol-guard",
            }),
            &store,
        )
        .unwrap();
        assert_eq!(
            deleted["answer"],
            json!({ "error": "native_resident_windows_access_denied" })
        );
        let malformed = evaluated(
            json!({
                "schema": "windows-private-state.v1", "op": "read",
                "directory": r"C:\Users\guard\.hol-guard", "name": r"..\x", "maximum_bytes": 8,
            }),
            &store,
        )
        .unwrap();
        assert_eq!(
            malformed["answer"],
            json!({ "error": "windows_private_state_request_invalid" })
        );
        assert_eq!(store.calls.borrow().len(), 1);
    }

    #[test]
    fn refuses_paths_outside_the_guard_home_before_touching_them() {
        let store = Recorder::default();
        for state in [
            json!({
                "schema": "windows-private-state.v1", "op": "read",
                "directory": r"C:\Users\guard\.hol-guard-other", "name": "a.json", "maximum_bytes": 8,
            }),
            json!({
                "schema": "windows-private-state.v1", "op": "write",
                "directory": r"C:\Users\guard\.hol-guard\native-runtime", "name": "a.json",
                "private_root": r"C:\Users\guard", "maximum_bytes": 8, "content_b64": "e30=",
            }),
            json!({
                "schema": "windows-private-state.v1", "op": "ensure",
                "directory": r"C:\Users\guard\.hol-guard\..\elsewhere",
            }),
        ] {
            assert_eq!(
                evaluated(state, &store),
                Err("native_windows_private_state_outside_guard_home".to_owned())
            );
        }
        assert!(store.calls.borrow().is_empty());
    }

    #[test]
    fn rejects_unknown_fields_in_the_envelope() {
        let parsed = serde_json::from_value::<ResidentRequest>(json!({
            "guard_home": r"C:\Users\guard\.hol-guard",
            "state": {
                "schema": "windows-private-state.v1", "op": "ensure",
                "directory": r"C:\Users\guard\.hol-guard",
            },
            "extra": true,
        }));
        assert!(parsed.is_err());
    }
}
