//! BPN-T068 to BPN-T070: the ledger, the cap and a stop on the relayed route.

use super::*;
use crate::browser_live::control::{apply, Change};
use crate::browser_live::open;
use crate::local_store_read::STORE_FILE_NAME;
use crate::mcp_tool_policy_decision::{Current, Decision};
use guard_command::effect_decision::GuardAction;
use guard_contracts::{
    BrowserMcpArtifactV1, McpToolArgumentsV1, McpToolCallArtifactV1, McpToolCallIdentityPayloadV1,
};
use serde_json::{json, Map};

fn home() -> tempfile::TempDir {
    let home = tempfile::tempdir().unwrap();
    Connection::open(home.path().join(STORE_FILE_NAME)).unwrap();
    home
}

fn request(home: &Path, session: Option<&str>) -> McpRelayDecideRequestV1 {
    serde_json::from_value(json!({
        "guard_home": home,
        "hash_workspace": "/work",
        "build": {
            "harness": "codex",
            "server_name": "playwright",
            "tool_name": "browser_navigate",
            "source_scope": "project",
            "config_path": "/work/.codex/config.toml",
            "transport": "stdio",
            "server_id": null,
            "server_fingerprint": null,
            "server_identity": null,
            "provider_catalog_hash": null,
            "tool": {"kind": "catalog", "entry": null},
        },
        "arguments": {"format": "mapping", "entries": []},
        "path": "/usr/bin:/bin",
        "launcher_home": "/work",
        "cwd": "/work",
        "catalog_state": "present",
        "params": {"name": "browser_navigate", "arguments": {}},
        "noise_session": session,
    }))
    .unwrap()
}

fn subject(site: usize) -> McpToolPolicySubjectV1 {
    let arguments = json!({"url": format!("https://site-{site}.example/start?q=typed")});
    McpToolPolicySubjectV1 {
        config: Map::new(),
        workspace: None,
        artifact: BrowserMcpArtifactV1 {
            name: "playwright".to_owned(),
            command: Some("browser_navigate".to_owned()),
            metadata: json!({"server_name": "playwright"})
                .as_object()
                .cloned()
                .unwrap(),
        },
        artifact_type: "mcp_tool".to_owned(),
        artifact_id: "codex:project:playwright:browser_navigate".to_owned(),
        harness: "codex".to_owned(),
        publisher: None,
        artifact_hash: "exact-hash".to_owned(),
        arguments: McpToolArgumentsV1::Mapping {
            entries: arguments
                .as_object()
                .cloned()
                .unwrap()
                .into_iter()
                .collect(),
        },
        extension: None,
        noise_session: None,
    }
}

fn resolved(live: Option<Call>) -> Resolved {
    Resolved {
        identity: McpToolCallIdentityPayloadV1 {
            artifact: McpToolCallArtifactV1 {
                artifact_id: "codex:project:playwright:browser_navigate".to_owned(),
                name: "browser_navigate".to_owned(),
                harness: "codex".to_owned(),
                source_scope: "project".to_owned(),
                config_path: "/work/.codex/config.toml".to_owned(),
                command: None,
                transport: Some("stdio".to_owned()),
                publisher: None,
                metadata: Map::new(),
            },
            runtime_private_metadata: Map::new(),
            artifact_hash: None,
            risk_categories: Vec::new(),
        },
        decision: Decision::plain(Current {
            action: GuardAction::Review,
            source: "native".to_owned(),
            signals: Vec::new(),
            summary: "opens a page".to_owned(),
            risk_categories: Vec::new(),
        }),
        connector_setup: None,
        mode: "enforce".to_owned(),
        redaction_level: None,
        opened: None,
        noise: None,
        live,
        fill: None,
        used: None,
    }
}

/// The refusal in place of the card for `site`, or `None` once the card is filed and counted.
fn ask(request: &McpRelayDecideRequestV1, site: usize) -> Option<Refusal> {
    let resolved = resolved(call(request, &subject(site), None).unwrap());
    match over_cap(request, &resolved) {
        Ok(place) => {
            resolved.live.as_ref().expect("a browser call").asked();
            place.expect("a counted ask").keep();
            None
        }
        Err(refusal) => Some(refusal),
    }
}

#[test]
fn the_sixth_ask_of_a_relayed_session_is_the_pause() {
    let home = home();
    let storm = request(home.path(), Some(&"a".repeat(32)));
    for site in 0..5 {
        assert_eq!(ask(&storm, site), None, "ask {site}");
    }
    let paused = Some((control::PAUSED_REASON, control::CAP_LINE));
    assert_eq!(ask(&storm, 5), paused);
    let store = open(home.path()).unwrap();
    assert_eq!(refusal(&storm, Some(&store.connection)), Ok(paused));
    let other = request(home.path(), Some(&"b".repeat(32)));
    assert_eq!(refusal(&other, Some(&store.connection)), Ok(None));
    let (rows, routes, sites): (i64, String, i64) = store
        .connection
        .query_row(
            "select count(*), min(route), count(distinct site) from browser_ask_ledger",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!((rows, routes.as_str(), sites), (5, MCP_ROUTE, 5));
}

#[test]
fn the_users_own_cap_is_the_one_that_counts() {
    let home = home();
    std::fs::write(home.path().join("config.toml"), "browser_ask_cap = 2\n").unwrap();
    let storm = request(home.path(), Some(&"a".repeat(32)));
    assert_eq!(ask(&storm, 0), None);
    assert_eq!(ask(&storm, 1), None);
    assert!(ask(&storm, 2).is_some());
}

#[test]
fn a_stop_refuses_the_session_with_one_plain_line() {
    let home = home();
    let task = request(home.path(), Some(&"a".repeat(32)));
    let key =
        crate::browser_grant_scope::session_ref_digest(task.noise_session.as_deref()).unwrap();
    let store = open(home.path()).unwrap();
    assert_eq!(refusal(&task, Some(&store.connection)), Ok(None));
    apply(&store.connection, &key, "codex", Change::Stop, now_unix()).unwrap();
    let stopped = refusal(&task, Some(&store.connection)).unwrap().unwrap();
    assert_eq!(stopped, (control::STOPPED_REASON, control::STOPPED_LINE));
    let Answer::Block { message, data } = answer(&task, stopped) else {
        panic!("a stopped session's call is blocked");
    };
    assert!(message.ends_with(control::STOPPED_LINE), "{message}");
    assert_eq!(data["guardReasonCode"], json!(control::STOPPED_REASON));
    assert_eq!(data["approvalRequests"], json!([]));
    // A relay names a session on browser calls only, so any other call is untouched.
    let other = request(home.path(), None);
    assert_eq!(refusal(&other, Some(&store.connection)), Ok(None));
}

#[test]
fn a_stop_of_every_session_refuses_a_relay_no_call_has_named() {
    let home = home();
    let mut task = request(home.path(), Some(&"a".repeat(32)));
    let store = open(home.path()).unwrap();
    let every = control::EVERY_SESSION;
    apply(&store.connection, every, "", Change::Stop, now_unix()).unwrap();
    let mut answered = |stops| {
        task.browser_stops = stops;
        refusal(&task, Some(&store.connection)).unwrap()
    };
    let stopped = Some((control::STOPPED_REASON, control::STOPPED_LINE));
    assert_eq!(answered(Some(0)), stopped, "started before the stop");
    assert_eq!(answered(Some(1)), None, "started after it");
    assert_eq!(answered(None), None, "a relay that sends no count");
}

#[test]
fn a_calls_risks_name_the_approval_center_of_its_own_guard_home() {
    use guard_command::browser_guard_origin::{
        current_guard_home, guard_daemon_ports, scope_call_guard_home,
    };
    let (own, other) = (home(), home());
    let own_ports = guard_daemon_ports(Some(own.path()), None);
    let other_ports = guard_daemon_ports(Some(other.path()), None);
    let view = super::super::view::HarnessView {
        config: Map::new(),
        hash_config: Map::new(),
        mode: "prompt".to_owned(),
        layers: Vec::new(),
        layers_unavailable: false,
        receipt_redaction_level: None,
    };
    let names_guard = |port: u16| {
        let mut request = request(own.path(), None);
        request.arguments = serde_json::from_value(json!({
            "format": "mapping",
            "entries": [["url", format!("http://127.0.0.1:{port}/")]],
        }))
        .unwrap();
        super::super::resolve::identity(&request, &view, "control".to_owned(), None)
            .unwrap()
            .risk_categories
            .iter()
            .any(|risk| risk == "browser_guard_origin")
    };
    // The resident that answers was started for another Guard home.
    let _resident = scope_call_guard_home(other.path().to_str());
    for port in &own_ports {
        assert!(names_guard(*port), "{port} is the call's own");
    }
    for port in other_ports.iter().filter(|port| !own_ports.contains(port)) {
        assert!(!names_guard(*port), "{port} is another home's");
    }
    assert_eq!(current_guard_home().as_deref(), Some(other.path()));
}
