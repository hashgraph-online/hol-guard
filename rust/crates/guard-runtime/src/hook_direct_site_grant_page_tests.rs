use super::super::super::review_request::browser::HookLaunch;
#[cfg(unix)]
use super::super::super::tests::workspace;
use super::super::super::tests::{binding, local_store, sign_decision, SIGNED_AT};
use super::super::{
    answer, forget_unless_browser_review, selectors, Context, SiteSelectors, BROWSER_REVIEW_CODE,
};
use super::*;
use guard_command::hook_responses::Object;
use rusqlite::params;
use serde_json::json;

fn call(session: &str, tool: &str, input: Value) -> Map<String, Value> {
    json!({
        "hook_event_name": "PreToolUse",
        "session_id": session,
        "tool_use_id": format!("{tool}-call"),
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

/// The user's Claude Code state under `home`, declaring `playwright` with `args`.
fn declare(home: &Path, args: &[&str]) {
    let state = json!({"mcpServers": {"playwright": {"command": "npx", "args": args}}});
    std::fs::write(home.join(".claude.json"), state.to_string()).unwrap();
}

fn save(connection: &Connection, selector: &str, action: &str) {
    connection
        .execute(
            "insert into policy_decisions
             (harness, scope, artifact_id, action, artifact_hash, source, created_at, updated_at,
              expires_at)
             values ('claude-code', 'artifact', ?1, ?2, null, 'approval-gate', ?3, ?3,
                     '2999-01-01T00:00:00+00:00')",
            params![selector, action, SIGNED_AT],
        )
        .unwrap();
    sign_decision(connection, connection.last_insert_rowid());
}

/// The plain `site` selector among `selectors`: the one a site grant names with no category.
fn site(selectors: &SiteSelectors) -> String {
    selectors
        .iter()
        .find(|selector| {
            !selector.contains(":session:")
                && selector
                    .rsplit_once(":site:")
                    .is_some_and(|(_, tail)| !tail.contains(':'))
        })
        .cloned()
        .unwrap_or_else(|| panic!("no site selector in {selectors:?}"))
}

struct Session<'a> {
    connection: &'a Connection,
    home: String,
    workspace: String,
    id: &'a str,
}

impl Session<'_> {
    fn context<'b>(
        &'b self,
        payload: &'b Map<String, Value>,
        bound: &'b crate::policy_store::policy_store_direct_lane::DirectLaneBinding,
    ) -> Context<'b> {
        Context {
            harness: HARNESS,
            payload,
            recorded_payload: payload,
            workspace: &self.workspace,
            home_dir: &self.home,
            guard_home: &self.home,
            binding: bound,
            hint: None,
        }
    }

    /// The hook's site selectors and answer for one reviewed call.
    fn run(&self, tool: &str, input: Value) -> (SiteSelectors, Option<Value>) {
        let payload = call(self.id, tool, input);
        let bound = binding();
        let context = self.context(&payload, &bound);
        let found = selectors(&context, &review());
        let answered = answer(&context, self.connection, &review(), &found).unwrap();
        (found, answered)
    }

    fn snapshot(&self) -> Option<Value> {
        self.run("browser_snapshot", json!({})).1
    }

    fn launch(&self) -> HookLaunch<'_> {
        HookLaunch {
            workspace: Some(&self.workspace),
            home_dir: Some(&self.home),
        }
    }

    /// A navigation's `PostToolUse`, its answer reporting `page`.
    fn answered(&self, input: Value, page: &str) {
        let mut payload = call(self.id, "browser_navigate", input);
        payload.insert("hook_event_name".to_owned(), json!("PostToolUse"));
        payload.insert(
            "tool_response".to_owned(),
            json!([{"type": "text", "text": format!("### Page state\n- Page URL: {page}\n")}]),
        );
        bridge::confirm(HARNESS, &payload, Path::new(&self.home), self.launch());
    }

    /// A navigation decided and answered on the page it asked for.
    fn navigate(&self, input: Value) -> (SiteSelectors, Option<Value>) {
        let decided = self.run("browser_navigate", input.clone());
        let page = input["url"].as_str().unwrap().to_owned();
        self.answered(input, &page);
        decided
    }
}

#[cfg(unix)]
#[test]
fn a_read_that_names_no_page_is_covered_on_the_site_a_granted_navigation_opened() {
    let (path, connection) = local_store("hook-page-memory");
    let home = path.parent().unwrap().to_str().unwrap().to_owned();
    declare(Path::new(&home), &["@playwright/mcp@latest"]);
    let session = Session {
        connection: &connection,
        home: home.clone(),
        workspace: workspace("hook-page-memory"),
        id: "page-session",
    };
    let docs = json!({"url": "https://docs.example.test/guide"});
    // Nothing remembered yet: the read keeps its review.
    assert_eq!(session.snapshot(), None);
    // A navigation no grant covers is reviewed and remembers nothing.
    let (opened, answered) = session.navigate(docs.clone());
    assert_eq!(answered, None);
    assert!(opened.page.is_some(), "{opened:?}");
    assert_eq!(session.snapshot(), None);

    save(&connection, &site(&opened), "allow");
    let (_, answered) = session.run("browser_navigate", docs.clone());
    assert!(answered.is_some(), "the site grant allows the navigation");
    // Until the navigation's answer confirms the page, nothing is scoped to it.
    assert_eq!(session.snapshot(), None);
    // A navigation that redirected to another site confirms nothing.
    session.answered(docs.clone(), "https://elsewhere.example.test/landing");
    assert_eq!(session.snapshot(), None);
    session.answered(docs.clone(), "https://docs.example.test/guide");
    assert_eq!(session.snapshot(), None, "a pending page is confirmed once");
    session.navigate(docs.clone());
    let read = session
        .snapshot()
        .expect("the grant covers a read of the page it opened");
    assert_eq!(read["approval_reuse_status"], json!("accepted"));
    let settings = Path::new(&home).join("config.toml");
    std::fs::write(
        &settings,
        "browser_blocked_sites = [\"docs.example.test\"]\n",
    )
    .unwrap();
    assert_eq!(session.snapshot(), None, "no grant covers a blocked site");
    std::fs::remove_file(&settings).unwrap();
    assert!(session.snapshot().is_some());
    let (_, console) = session.run("browser_console_messages", json!({}));
    assert!(console.is_some(), "a console read stays on the page");

    // A call the policy reviews as a browser action leaves the page to the site-grant step; one
    // it allowed outright (a routine lift, a saved exact-action allow) clears it first.
    let click = call(
        session.id,
        "browser_click",
        json!({"element": "Next", "ref": "e3"}),
    );
    let reviewed = json!({"result": {"reason_code": BROWSER_REVIEW_CODE}}).to_string();
    forget_unless_browser_review(HARNESS, &click, &home, reviewed.as_bytes());
    assert!(session.snapshot().is_some());
    let allowed = json!({"result": {"reason_code": "native_mcp_tool_allowed"}}).to_string();
    forget_unless_browser_review(HARNESS, &click, &home, allowed.as_bytes());
    assert_eq!(
        session.snapshot(),
        None,
        "an allowed click may have left the page"
    );
    session.navigate(docs.clone());
    forget_unless_browser_review(HARNESS, &click, &home, b"not json");
    assert_eq!(
        session.snapshot(),
        None,
        "an unreadable edge clears the page"
    );
    session.navigate(docs.clone());

    // Another harness session has not opened the page.
    let other = Session {
        connection: &connection,
        home: home.clone(),
        workspace: session.workspace.clone(),
        id: "another-session",
    };
    assert_eq!(other.snapshot(), None);

    // A click may leave the page: the read is reviewed until a granted navigation again.
    session.run("browser_click", json!({"element": "Next", "ref": "e7"}));
    assert_eq!(session.snapshot(), None);
    session.navigate(docs.clone());
    assert!(session.snapshot().is_some());
    // A navigation to a site no grant covers forgets the page before it is decided.
    let (_, elsewhere) = session.navigate(json!({"url": "https://other.example.test/"}));
    assert_eq!(elsewhere, None);
    assert_eq!(session.snapshot(), None);

    // A block saved for the remembered site outranks the grant.
    let (blocked, _) = session.navigate(docs);
    assert!(session.snapshot().is_some());
    let deny = blocked
        .deny
        .first()
        .cloned()
        .expect("the site's deny selector");
    save(&connection, &deny, "block");
    assert_eq!(session.snapshot(), None);
}

#[cfg(unix)]
#[test]
fn a_shared_profile_or_another_harness_remembers_no_page() {
    let (path, connection) = local_store("hook-page-shared");
    let home = path.parent().unwrap().to_str().unwrap().to_owned();
    declare(Path::new(&home), &["@playwright/mcp@latest", "--shared"]);
    let payload = call(
        "page-session",
        "browser_navigate",
        json!({"url": "https://docs.example.test/guide"}),
    );
    let bound = binding();
    let session = Session {
        connection: &connection,
        home: home.clone(),
        workspace: workspace("hook-page-shared"),
        id: "page-session",
    };
    let found = selectors(&session.context(&payload, &bound), &review());
    assert_eq!(found.page, None, "{found:?}");

    let intent = json!({
        "intent": NAVIGATION_INTENT,
        "driver_identity_hash": "ab12",
        "profile_mode": "isolated",
        "risk_categories": ["browser_navigation"],
        "target_origin": "https://docs.example.test",
    });
    assert!(navigation(HARNESS, &payload, &home, &intent).is_some());
    assert_eq!(navigation("codex", &payload, &home, &intent), None);
    let mut shared = intent.clone();
    shared["risk_categories"] = json!(["browser_navigation", SHARED_PROFILE_RISK]);
    assert_eq!(navigation(HARNESS, &payload, &home, &shared), None);
    let mut remote = intent;
    remote["profile_mode"] = json!("remote-debugging");
    assert_eq!(navigation(HARNESS, &payload, &home, &remote), None);
}
