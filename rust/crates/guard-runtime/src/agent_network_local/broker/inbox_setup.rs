//! Headless counterpart of the dashboard's invited-device setup.
//! Keep owner credentials, device proofs and pairing material inside Guard.
use super::*;
use crate::managed_policy_load::{load_managed_policy, ManagedPolicySource, ManagedPolicyStatus};
use guard_command::egress_caller_policy::HostedInboxPolicy;
mod project_brief;
mod questions;
pub(crate) use questions::Endpoint;

fn match_inbox_field(actual: &str, expected: &str) -> Result<(), (u16, Value)> {
    if actual != expected {
        return Err((409, json!({"error":"inbox_mismatch"})));
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Step {
    CheckConnection {},
    CheckInbox {
        profile_id: String,
        network_id: String,
        device_key_id: Option<String>,
    },
    ListTeammates {},
    TeammateBrief {
        handle: String,
        project: String,
        task: String,
        // Absent reads the local brief. Empty removes it.
        text: Option<String>,
    },
    SetTeammateAccess {
        handle: String,
        allow: bool,
        #[serde(default)]
        written_replies: bool,
    },
    SetTeammateNote {
        handle: String,
        task: Option<String>,
        local_task: Option<String>,
        text: String,
    },
    ResolveTeammateTask {
        handle: String,
        project: String,
        local_task: String,
    },
    AskTeammate {
        handle: String,
        task: Option<String>,
        project: String,
        request_id: String,
        conversation: String,
        text: String,
        message: Option<String>,
    },
    CheckTeammate {
        handle: String,
        task: Option<String>,
        project: String,
        request_id: String,
        conversation: String,
    },
    PendingTeammateQuestions {
        task: Option<String>,
        project: String,
        conversation: String,
    },
    FinishTeammateQuestion {
        handle: String,
        task: Option<String>,
        project: String,
        request_id: String,
        conversation: String,
    },
    ReceiveTeammate {
        handle: String,
    },
    ReplyToTeammate {
        handle: String,
        question_id: String,
        text: String,
    },
    CheckQuestion {},
    CheckOwnerQuestion {
        #[serde(default)]
        allow_project_briefs: bool,
    },
    ReplyToOwner {
        question_id: String,
        text: String,
    },
    AnswerQuestion {
        question_id: String,
        text: String,
    },
    RequestDevice {},
    OpenInbox {
        expected_name: String,
    },
    Join {
        join_request: Value,
        network_id: String,
        confirmed_owner_fingerprint_sha256: String,
    },
}

thread_local! {
    static HOSTED: std::cell::RefCell<Option<HostedInboxPolicy>> = const { std::cell::RefCell::new(None) };
}

pub(super) fn brokered<T>(sync: impl FnMut() -> Result<T, SyncError>) -> Result<T, SyncError> {
    HOSTED.with_borrow(|policy| match policy {
        None => crate::cloud_bundle_fetch::brokered(sync),
        Some(policy) => {
            if load_managed_policy(&ManagedPolicySource::native()).status
                != ManagedPolicyStatus::Absent
            {
                return Err(SyncError::Failed("inbox_policy_changed".into()));
            }
            crate::cloud_bundle_fetch::brokered_with_policy(sync, policy)
        }
    })
}

pub(crate) fn run(home: &Path, input: &[u8], hosted: bool) -> Value {
    if hosted {
        if let Err((_, failure)) = gate(home) {
            return failure;
        }
        if load_managed_policy(&ManagedPolicySource::native()).status != ManagedPolicyStatus::Absent
        {
            return json!({"error":"use_managed_network"});
        }
        let Some(policy) = HostedInboxPolicy::from_environment() else {
            return json!({"error":"hosted_network_unavailable"});
        };
        HOSTED.set(Some(policy));
    }
    let result = setup(home, input);
    HOSTED.set(None);
    match result {
        Ok(result) => result,
        Err((_, failure)) => {
            json!({"error":failure["error"].as_str().unwrap_or("inbox_unavailable")})
        }
    }
}

fn setup(home: &Path, input: &[u8]) -> Reply {
    let invalid = || (400, json!({"error":"invalid_inbox_request"}));
    if !home.is_absolute() || input.len() > 48 * 1024 {
        return Err(invalid());
    }
    gate(home)?;
    let step: Step = serde_json::from_slice(input).map_err(|_| invalid())?;
    if matches!(step, Step::CheckConnection {}) {
        return match brokered(|| {
            let reachable = agent_network_transport::inbox_reachable();
            if guard_command::egress_broker::needs_pending() {
                Err(SyncError::Pending)
            } else {
                Ok(reachable)
            }
        }) {
            Ok(true) => Ok(json!({"state":"reachable"})),
            _ => Err((503, json!({"error":"inbox_connection_failed"}))),
        };
    }
    let owner = Owner::start(home)?;
    let profile = owner
        .recipient_profile()
        .ok_or_else(|| (403, json!({"error":"invited_device_required"})))?;
    let mut body =
        json!({"profile_version":1,"scope":profiles::scope(&owner),"profile_id":profile});
    match step {
        Step::CheckConnection {} => Err(invalid()),
        Step::CheckInbox {
            profile_id,
            network_id,
            device_key_id,
        } => {
            match_inbox_field(profile, &profile_id)?;
            questions::check_inbox(home, &owner, &network_id, device_key_id.as_deref())
        }
        action @ (Step::ListTeammates {}
        | Step::SetTeammateAccess { .. }
        | Step::TeammateBrief { .. }
        | Step::SetTeammateNote { .. }
        | Step::ResolveTeammateTask { .. }
        | Step::AskTeammate { .. }
        | Step::CheckTeammate { .. }
        | Step::PendingTeammateQuestions { .. }
        | Step::FinishTeammateQuestion { .. }
        | Step::ReceiveTeammate { .. }
        | Step::ReplyToTeammate { .. }) => questions::teammates::process(home, &owner, action),
        Step::CheckQuestion {} => {
            questions::process(home, &owner, questions::Kind::Check, None, false)
        }
        Step::CheckOwnerQuestion {
            allow_project_briefs,
        } => questions::process(
            home,
            &owner,
            questions::Kind::Owner,
            None,
            allow_project_briefs,
        ),
        Step::ReplyToOwner { question_id, text } => questions::process(
            home,
            &owner,
            questions::Kind::Owner,
            Some((question_id, text)),
            false,
        ),
        Step::AnswerQuestion { question_id, text } => questions::process(
            home,
            &owner,
            questions::Kind::Check,
            Some((question_id, text)),
            false,
        ),
        Step::RequestDevice {} => {
            body["action"] = json!("request_device");
            let pending = profiles::manage(home, &body)?;
            let id = pending["requestId"].as_str().ok_or_else(invalid)?;
            let code: String = id.chars().filter(|&c| c != '-').take(12).collect();
            if code.len() != 12 || !code.bytes().all(|c| c.is_ascii_hexdigit()) {
                return Err(invalid());
            }
            Ok(
                json!({"state":"awaiting_device_approval","expires_at":pending["expiresAt"],
                "review_code":format!("{} {} {}",&code[..4],&code[4..8],&code[8..]).to_ascii_uppercase()}),
            )
        }
        Step::OpenInbox { expected_name } => {
            body["action"] = json!("join_inbox");
            body["expected_name"] = json!(expected_name);
            if !profiles::valid_name(&body["expected_name"]) {
                return Err(invalid());
            }
            let (status, package) = mls_lifecycle::inbox_package(home, &profiles::scope(&owner));
            if status != 200 {
                return Err((status, package));
            }
            body["device_key_id"] = package["device_key_id"].clone();
            let mut payload = profiles::request(&body, &profiles::scope(&owner))?;
            payload["joinPackage"] = package["key_package"].clone();
            let inbox = enrollment::private_inbox(home, &body, &owner, &payload)?;
            let check = serde_json::to_vec(&json!([
                "guard-cluster-request/v1",
                package["key_package"],
                inbox["relay_uaid"]
            ]))
            .map_err(|_| invalid())?;
            let digest = hex::encode(Sha256::digest(check));
            Ok(
                json!({"state":"awaiting_invite","request_fingerprint":digest,"join_request":{
                "key_package":package["key_package"],"relay_uaid":inbox["relay_uaid"]}}),
            )
        }
        Step::Join {
            join_request,
            network_id,
            confirmed_owner_fingerprint_sha256,
        } => {
            // Both pins come from the owner's invitation, never the relay response.
            if !network_id
                .strip_prefix("network-")
                .is_some_and(|id| hex_id(id, 32))
                || !hex_id(&confirmed_owner_fingerprint_sha256, 64)
            {
                return Err(invalid());
            }
            let pins = Some((
                network_id.as_str(),
                confirmed_owner_fingerprint_sha256.as_str(),
            ));
            let mut preview = membership::preview(home, &join_request, pins)?;
            // A headless invocation must follow the cursor before its process exits.
            let mut pages = 1;
            while preview["invite"].is_null() && preview["more"] == true {
                if pages >= 64 {
                    return Err((503, json!({"error":"inbox_scan_incomplete"})));
                }
                preview = membership::preview(home, &join_request, pins)?;
                pages += 1;
            }
            owner.verify(home)?;
            if preview["state"] == "joined" {
                return Ok(preview);
            }
            let mut invite = preview["invite"].take();
            if invite.is_null() {
                return Ok(json!({"state":"awaiting_invite"}));
            }
            if invite["network_id"] != network_id
                || invite["owner_fingerprint_sha256"] != confirmed_owner_fingerprint_sha256
            {
                return Err((409, json!({"error":"invitation_mismatch"})));
            }
            invite["confirmed_owner_fingerprint_sha256"] =
                json!(confirmed_owner_fingerprint_sha256);
            match core::join_selected(
                home,
                &invite,
                Some((&profiles::scope(&owner), &join_request)),
            ) {
                (201 | 202, receipt) => {
                    Ok(json!({"state":"joined","network_id":receipt["network_id"]}))
                }
                failure => Err(failure),
            }
        }
    }
}

fn hex_id(id: &str, length: usize) -> bool {
    id.len() == length && id.bytes().all(|c| c.is_ascii_hexdigit())
}

pub(super) fn offers(raw: &[u8]) -> Option<Value> {
    let page: Value = serde_json::from_slice(raw).ok()?;
    exact(&page, &["offers"]).ok()?;
    let items = page["offers"].as_array()?;
    if items.len() > 16 {
        return None;
    }
    let mut requests = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for item in items {
        exact(item, &["deviceId", "keyPackage"]).ok()?;
        let device = item["deviceId"].as_str()?;
        let package = item["keyPackage"].as_str()?;
        if !is_uuid(device)
            || !seen.insert(device.to_ascii_lowercase())
            || !(128..=4096).contains(&package.len())
            || base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(package)
                .is_err()
        {
            return None;
        }
        requests.push(json!({"key_package":package,"relay_uaid":format!("uaid:cluster:{device}")}));
    }
    Some(json!({"requests":requests}))
}
