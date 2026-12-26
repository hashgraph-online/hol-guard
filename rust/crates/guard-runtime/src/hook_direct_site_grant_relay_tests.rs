#[cfg(unix)]
use super::super::super::tests::workspace;
use super::super::super::tests::{binding, local_store, sign_decision, SIGNED_AT};
use super::super::{answer, selectors, Context, SiteSelectors, BROWSER_REVIEW_CODE};
use super::*;
use rusqlite::Connection;

#[cfg(unix)]
#[path = "hook_direct_site_grant_relay_fill_tests.rs"]
mod fill;
#[cfg(unix)]
#[path = "hook_direct_site_grant_relay_paired_tests.rs"]
mod paired;

const HARNESS: &str = "codex";

fn call(tool: &str, input: Value) -> Map<String, Value> {
    json!({
        "hook_event_name": "PreToolUse",
        "session_id": "relay-site-session",
        "tool_use_id": "relay-site-call",
        "tool_name": format!("mcp__playwright__{tool}"),
        "tool_input": input,
    })
    .as_object()
    .unwrap()
    .clone()
}

fn review() -> Object {
    json!({
        "decision": "ask",
        "minimum_action": "review",
        "policy_action": "review",
        "reason_code": BROWSER_REVIEW_CODE,
        "reason": "Review this browser action.",
        "action": {"action_type": "mcp_tool", "event": "PreToolUse"},
    })
    .as_object()
    .unwrap()
    .clone()
}

/// The Codex user config under `home`, declaring `playwright` launched by `command`.
fn declare(home: &Path, command: &str, args: &[&str]) {
    let mut entry = toml::Table::new();
    entry.insert("command".into(), command.into());
    entry.insert(
        "args".into(),
        toml::Value::Array(args.iter().map(|arg| (*arg).into()).collect()),
    );
    let mut servers = toml::Table::new();
    servers.insert("playwright".into(), toml::Value::Table(entry));
    let mut config = toml::Table::new();
    config.insert("mcp_servers".into(), toml::Value::Table(servers));
    std::fs::create_dir_all(home.join(".codex")).unwrap();
    std::fs::write(home.join(".codex/config.toml"), config.to_string()).unwrap();
}

/// Guard's installer wrapping the Playwright server in this runtime's relay, deciding with
/// `guard_home`.
fn declare_relayed(home: &Path, guard_home: &str) {
    let own = std::env::current_exe().unwrap();
    declare(
        home,
        own.to_str().unwrap(),
        &[
            "mcp-relay",
            "python3",
            "-m",
            "codex_plugin_scanner.cli",
            "guard",
            "codex-mcp-proxy",
            "--guard-home",
            guard_home,
            "--server-name",
            "playwright",
            "--config-path",
            "/config.toml",
            "--command",
            "npx",
            "--arg=@playwright/mcp",
        ],
    );
}

fn save_grant(connection: &Connection, selector: &str, source: &str) {
    connection
        .execute(
            "insert into policy_decisions
             (harness, scope, artifact_id, action, artifact_hash, source, created_at, updated_at,
              expires_at)
             values (?1, 'artifact', ?2, 'allow', null, ?3, ?4, ?4, '2999-01-01T00:00:00+00:00')",
            params![HARNESS, selector, source, SIGNED_AT],
        )
        .unwrap();
    sign_decision(connection, connection.last_insert_rowid());
}

struct Call {
    payload: Map<String, Value>,
    home: String,
    workspace: String,
}

impl Call {
    fn selectors(&self) -> SiteSelectors {
        selectors(&self.context(&binding()), &review())
    }

    fn context<'a>(
        &'a self,
        binding: &'a crate::policy_store::policy_store_direct_lane::DirectLaneBinding,
    ) -> Context<'a> {
        Context {
            harness: HARNESS,
            payload: &self.payload,
            recorded_payload: &self.payload,
            workspace: &self.workspace,
            home_dir: &self.home,
            guard_home: &self.home,
            binding,
            hint: None,
        }
    }
}

#[cfg(unix)]
#[test]
fn a_read_that_names_no_page_is_left_to_the_relay_once_its_driver_has_a_site_grant() {
    let (path, connection) = local_store("relay-site-grant");
    let home = path.parent().unwrap().to_str().unwrap().to_owned();
    let workspace = workspace("relay-site-grant");
    declare_relayed(Path::new(&home), &home);
    let make = |tool: &str, input: Value| Call {
        payload: call(tool, input),
        home: home.clone(),
        workspace: workspace.clone(),
    };
    let snapshot = make("browser_snapshot", json!({}));
    let evaluate = make(
        "browser_evaluate",
        json!({"function": "() => document.title"}),
    );
    // No site grant yet: the hook's review stands.
    assert!(!snapshot.selectors().relay);
    // A routine navigation on the relayed launch files the driver's site grant.
    let navigate = make(
        "browser_navigate",
        json!({"url": "https://docs.example.test/guide"}),
    );
    let site = navigate.selectors().grant[0].clone();
    save_grant(&connection, &site, "cloud-sync");
    assert!(
        !snapshot.selectors().relay,
        "only the approval gate's allow"
    );
    save_grant(&connection, &site, "approval-gate");

    let relayed = snapshot.selectors();
    assert!(relayed.relay && relayed.grant.is_empty(), "{relayed:?}");
    let bound = binding();
    let answered = answer(&snapshot.context(&bound), &connection, &review(), &relayed)
        .unwrap()
        .expect("the relay decides the read");
    assert_eq!(answered["approval_reuse_status"], json!("accepted"));
    // A script, or a call that names its page, is never left to the relay this way.
    assert!(!evaluate.selectors().relay);
    assert!(!navigate.selectors().relay);

    // A relay told another Guard home would decide with another policy: the review stands.
    let other = tempfile::tempdir().unwrap();
    declare_relayed(Path::new(&home), other.path().to_str().unwrap());
    assert!(!snapshot.selectors().relay);
    declare_relayed(Path::new(&home), &home);
    assert!(snapshot.selectors().relay);

    // A launch the relay does not wrap keeps the review, whatever the grant.
    declare(Path::new(&home), "npx", &["@playwright/mcp"]);
    assert!(!snapshot.selectors().relay);
}

#[cfg(unix)]
#[test]
fn a_site_grant_on_a_relayed_launch_hands_the_session_to_the_relay() {
    use crate::hook_direct::saved_decision::review_request::browser::hook_server_identity_hash;
    use crate::relay_session_handoff::{call_digest, handed_session};
    let (path, connection) = local_store("relay-site-handoff");
    let home = path.parent().unwrap().to_str().unwrap().to_owned();
    let workspace = workspace("relay-site-handoff");
    declare_relayed(Path::new(&home), &home);
    let input = json!({"url": "https://docs.example.test/guide"});
    let navigate = Call {
        payload: call("browser_navigate", input.clone()),
        home: home.clone(),
        workspace,
    };
    let selectors = navigate.selectors();
    let handoff = selectors
        .handoff
        .clone()
        .expect("a relayed launch hands over");
    let server = hook_server_identity_hash(HARNESS, "playwright");
    let arguments = input.as_object().unwrap();
    assert_eq!(
        Some(handoff.call_digest.clone()),
        call_digest(HARNESS, &server, "browser_navigate", arguments),
        "the relay names the same call"
    );
    let now = i64::MAX / 2;
    assert_eq!(None, handed_session(&connection, &handoff.call_digest, 0));
    let bound = binding();
    // No grant answers the call: nothing is handed over.
    assert!(answer(
        &navigate.context(&bound),
        &connection,
        &review(),
        &selectors
    )
    .unwrap()
    .is_none());
    assert_eq!(None, handed_session(&connection, &handoff.call_digest, 0));
    save_grant(&connection, &selectors.grant[0], "approval-gate");
    let answered = answer(
        &navigate.context(&bound),
        &connection,
        &review(),
        &selectors,
    )
    .unwrap()
    .expect("the grant allows the navigation");
    assert_eq!(answered["approval_reuse_status"], json!("accepted"));
    let started = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    assert_eq!(
        Some(handoff.session_ref_digest.clone()),
        handed_session(&connection, &handoff.call_digest, started)
    );
    assert_eq!(None, handed_session(&connection, &handoff.call_digest, now));

    // A launch the relay does not wrap hands nothing over.
    declare(Path::new(&home), "npx", &["@playwright/mcp"]);
    assert_eq!(None, navigate.selectors().handoff);
}

#[test]
fn only_an_untargeted_routine_inspection_reads_as_one() {
    let driver = "ab12";
    let intent = |extra: Value| {
        let mut intent = json!({"intent": INSPECT_INTENT, "driver_identity_hash": driver});
        for (key, value) in extra.as_object().unwrap() {
            intent[key] = value.clone();
        }
        intent
    };
    let inspection = ["browser_inspection".to_owned()];
    assert_eq!(
        untargeted_read(&intent(json!({})), &inspection),
        Some(driver)
    );
    let shared = [
        "browser_inspection".to_owned(),
        "browser_shared_profile".to_owned(),
    ];
    assert_eq!(untargeted_read(&intent(json!({})), &shared), None);
    let origin = json!({"target_origin": "https://docs.example.test"});
    assert_eq!(untargeted_read(&intent(origin), &inspection), None);
    let surface = json!({"sensitive_surface_flags": ["password"]});
    assert_eq!(untargeted_read(&intent(surface), &inspection), None);
    let navigation = json!({"intent": "browser.navigation"});
    assert_eq!(untargeted_read(&intent(navigation), &inspection), None);
    let odd = json!({"driver_identity_hash": "ab%"});
    assert_eq!(untargeted_read(&intent(odd), &inspection), None);
    let reviewed = deferred(&review());
    assert_eq!(reviewed["decision"], json!("allow"));
    assert_eq!(reviewed["reason_code"], json!(RELAY_REASON_CODE));
}

#[cfg(unix)]
#[test]
fn an_approved_call_on_a_relayed_launch_is_handed_to_the_relay_for_that_call_only() {
    use crate::hook_direct::saved_decision::review_request::browser::hook_server_identity_hash;
    use crate::relay_session_handoff::call_digest;
    let (path, _connection) = local_store("relay-approved-call");
    let home = path.parent().unwrap().to_str().unwrap().to_owned();
    let workspace = workspace("relay-approved-call");
    declare_relayed(Path::new(&home), &home);
    crate::relay_approved_call::seed_resident_key(Path::new(&home));
    let input = json!({"element": "Save button", "ref": "e12"});
    let click = Call {
        payload: call("browser_click", input.clone()),
        home: home.clone(),
        workspace,
    };
    let launch = || HookLaunch {
        workspace: Some(click.workspace.as_str()),
        home_dir: Some(click.home.as_str()),
    };
    let approved = approved_call(HARNESS, &click.payload, &home, launch())
        .expect("a relayed launch hands over");
    let server = hook_server_identity_hash(HARNESS, "playwright");
    assert_eq!(server, approved.server_identity_hash);
    assert_eq!(
        Some(approved.call_digest.clone()),
        call_digest(
            HARNESS,
            &server,
            "browser_click",
            input.as_object().unwrap()
        ),
        "the relay names the same call"
    );
    approved.record();
    let need = crate::relay_approved_call::need(&approved.call_digest, "relay-a", &server);
    assert_eq!(
        Some(json!({"approved": true})),
        crate::relay_approved_call::answer(Some(Path::new(&home)), &need)
    );

    // A launch the relay does not wrap hands nothing over.
    declare(Path::new(&home), "npx", &["@playwright/mcp"]);
    assert_eq!(
        None,
        approved_call(HARNESS, &click.payload, &home, launch())
    );
}

#[cfg(unix)]
#[test]
fn a_live_decision_admission_hands_the_approved_call_to_the_relay() {
    use crate::hook_direct::saved_decision::review_request::browser::hook_server_identity_hash;
    let (path, connection) = local_store("relay-live-admission");
    let home = path.parent().unwrap().to_str().unwrap().to_owned();
    let workspace = workspace("relay-live-admission");
    declare_relayed(Path::new(&home), &home);
    crate::relay_approved_call::seed_resident_key(Path::new(&home));
    let payload = call(
        "browser_click",
        json!({"element": "Save button", "ref": "e12"}),
    );
    let server = hook_server_identity_hash(HARNESS, "playwright");
    let launch = HookLaunch {
        workspace: Some(workspace.as_str()),
        home_dir: Some(home.as_str()),
    };
    let digest = approved_call(HARNESS, &payload, &home, launch)
        .expect("a relayed launch hands over")
        .call_digest;
    let need = crate::relay_approved_call::need(&digest, "relay-a", &server);
    let admission = |status: &str| {
        let args = json!({
            "harness": HARNESS,
            "approval_reuse_status": status,
            "relay_call": {"payload": payload, "workspace": workspace, "home_dir": home},
        });
        crate::relay_approved_call::record_admitted(&connection, &home, args.as_object().unwrap())
            .expect("records");
    };
    admission("pending");
    assert_eq!(
        Some(json!({"approved": false})),
        crate::relay_approved_call::answer(Some(Path::new(&home)), &need),
        "only an accepted admission hands the call over"
    );
    admission("accepted");
    assert_eq!(
        Some(json!({"approved": true})),
        crate::relay_approved_call::answer(Some(Path::new(&home)), &need)
    );

    // An accepted read that names no page may be the hook leaving the read to the relay, which
    // checks the open page itself: it hands no approval over.
    let snapshot = call("browser_take_screenshot", json!({}));
    let shot = approved_call(HARNESS, &snapshot, &home, launch)
        .expect("a relayed launch")
        .call_digest;
    let args = json!({
        "harness": HARNESS,
        "approval_reuse_status": "accepted",
        "relay_call": {"payload": snapshot, "workspace": workspace, "home_dir": home},
    });
    crate::relay_approved_call::record_admitted(&connection, &home, args.as_object().unwrap())
        .expect("records");
    let need = crate::relay_approved_call::need(&shot, "relay-a", &server);
    assert_eq!(
        Some(json!({"approved": false})),
        crate::relay_approved_call::answer(Some(Path::new(&home)), &need),
        "a relay deferral is not an approval"
    );
}

#[cfg(unix)]
#[test]
fn a_shared_profile_read_is_left_to_the_relay_only_under_this_sessions_site_grant() {
    let (path, connection) = local_store("relay-session-site");
    let home = path.parent().unwrap().to_str().unwrap().to_owned();
    let workspace = workspace("relay-session-site");
    declare_relayed(Path::new(&home), &home);
    let payload = call("browser_take_screenshot", json!({}));
    let launch = HookLaunch {
        workspace: Some(workspace.as_str()),
        home_dir: Some(home.as_str()),
    };
    let (driver, session, other) = ("ab12", "cd34", "ef56");
    let intent = |session: Option<&str>| {
        let mut intent = json!({"intent": INSPECT_INTENT, "driver_identity_hash": driver});
        if let Some(session) = session {
            intent["session_ref_digest"] = json!(session);
        }
        intent
    };
    let shared = [
        "browser_inspection".to_owned(),
        "browser_shared_profile".to_owned(),
    ];
    let decides = |intent: &Value| relay_decides(HARNESS, &payload, &home, launch, intent, &shared);
    let site = "https://docs.example.test";
    // A plain site grant never covers a shared profile (PRD 5.5).
    save_grant(
        &connection,
        &format!("browser-grant:v2:{driver}:site:{site}"),
        "approval-gate",
    );
    assert!(!decides(&intent(Some(session))));
    // Nor does another session's grant.
    save_grant(
        &connection,
        &format!("browser-grant:v2:{driver}:session:{other}:site:{site}"),
        "approval-gate",
    );
    assert!(!decides(&intent(Some(session))));
    // Only one the approval gate saved for this session.
    let ours = format!("browser-grant:v2:{driver}:session:{session}:site:{site}");
    save_grant(&connection, &ours, "cloud-sync");
    assert!(!decides(&intent(Some(session))));
    save_grant(&connection, &ours, "approval-gate");
    assert!(decides(&intent(Some(session))));
    // A call that names no session, or another session, keeps its review.
    assert!(!decides(&intent(None)));
    assert!(!decides(&intent(Some("0123"))));
    // The routine reading of the same read is unchanged.
    assert_eq!(untargeted_read(&intent(Some(session)), &shared), None);

    // A launch the relay does not wrap keeps the review, whatever the grant.
    declare(Path::new(&home), "npx", &["@playwright/mcp"]);
    assert!(!decides(&intent(Some(session))));
}

#[cfg(unix)]
#[test]
fn a_shared_profile_read_left_to_the_relay_hands_the_session_over() {
    use crate::hook_direct::saved_decision::review_request::browser::hook_server_identity_hash;
    use crate::relay_session_handoff::handed_session;
    let (path, connection) = local_store("relay-session-handoff");
    let home = path.parent().unwrap().to_str().unwrap().to_owned();
    let workspace = workspace("relay-session-handoff");
    declare_relayed(Path::new(&home), &home);
    let read = Call {
        payload: call("browser_take_screenshot", json!({})),
        home: home.clone(),
        workspace: workspace.clone(),
    };
    let launch = HookLaunch {
        workspace: Some(workspace.as_str()),
        home_dir: Some(home.as_str()),
    };
    let session = "cd34".repeat(16);
    let intent = json!({
        "intent": INSPECT_INTENT,
        "driver_identity_hash": "ab12",
        "session_ref_digest": session.as_str(),
        "mcp_server_identity_hash": hook_server_identity_hash(HARNESS, "playwright"),
        "mcp_tool_name": "browser_take_screenshot",
    });
    let handoff = handoff(HARNESS, &read.payload, &home, launch, &intent)
        .expect("a relayed launch hands the session over");
    let relayed = SiteSelectors {
        relay: true,
        handoff: Some(handoff.clone()),
        ..SiteSelectors::default()
    };
    assert_eq!(None, handed_session(&connection, &handoff.call_digest, 0));
    let bound = binding();
    let answered = answer(&read.context(&bound), &connection, &review(), &relayed)
        .unwrap()
        .expect("the relay decides the read");
    assert_eq!(answered["reason_code"], json!(RELAY_REASON_CODE));
    // The relay finds the session the hook read, so this session's `session-site` grant applies.
    assert_eq!(
        Some(session),
        handed_session(&connection, &handoff.call_digest, 0)
    );
}
