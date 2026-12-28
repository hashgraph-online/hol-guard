//! SBP-T011: how often Guard asks in a synthetic day of browser work.
//!
//! The set in `tests/fixtures/browser_work_mix.v1.json` holds 5,600 steps, the same 1,120 for each
//! agent tool, sent through the whole pre-tool chain under the shipped settings. No model and no
//! browser runs. A batch counts as its parts. The asks per 1,000 steps are checked in: a change
//! may lower a number, never raise it.
//!
//! Every ask is answered once and not saved, so the number is what a person sees who never uses
//! Always allow.

use crate::edge::evaluate_pre_tool_chain;
use crate::policy_enforcement::tests::{policy, snapshot};
use crate::policy_enforcement::AdmittedPolicySnapshot;
use guard_command::local_supply_chain::posture_risk_actions;
use guard_contracts::GuardHookEnvelopeV2;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;

const MIX: &str = include_str!("../../../../tests/fixtures/browser_work_mix.v1.json");
/// Where Cursor and the others start the browser server from.
const LAUNCH: [&str; 2] = ["npx", "@playwright/mcp@latest"];

#[derive(Deserialize)]
struct Mix {
    steps_per_1000: BTreeMap<String, usize>,
    sessions: Vec<Sessions>,
    paths: Vec<String>,
    batches: Batches,
    tools: Vec<Tool>,
    ceiling_per_1000: BTreeMap<String, Rate>,
}

#[derive(Deserialize)]
struct Sessions {
    count: usize,
    steps: usize,
    sites: Vec<String>,
}

#[derive(Deserialize)]
struct Batches {
    every: usize,
    steps: usize,
}

#[derive(Deserialize)]
struct Tool {
    id: String,
    harness: String,
    server: String,
    batch: Option<String>,
    calls: BTreeMap<String, Call>,
}

#[derive(Clone, Deserialize)]
struct Call {
    tool: String,
    input: Value,
}

/// Asks and refusals per 1,000 steps, rounded up.
#[derive(Debug, Default, Deserialize, PartialEq)]
struct Rate {
    asks: usize,
    refused: usize,
}

#[derive(Default)]
struct Tally {
    steps: usize,
    asks: usize,
    refused: usize,
}

impl Tally {
    fn rate(&self) -> Rate {
        let per_1000 = |count: usize| (count * 1000).div_ceil(self.steps);
        Rate {
            asks: per_1000(self.asks),
            refused: per_1000(self.refused),
        }
    }
}

/// The next step kind: the one furthest behind its share after `done` steps.
fn next_kind(mix: &Mix, sent: &mut BTreeMap<String, usize>, done: usize) -> String {
    let behind = |kind: &String, share: usize| {
        let sent = sent.get(kind).copied().unwrap_or(0);
        (share * (done + 1)) as i64 - (sent * 1000) as i64
    };
    let (kind, _) = mix
        .steps_per_1000
        .iter()
        .max_by_key(|(kind, share)| behind(kind, **share))
        .expect("a step kind");
    let kind = kind.clone();
    *sent.entry(kind.clone()).or_default() += 1;
    kind
}

/// The configuration that starts the public driver, where each agent tool keeps its own.
fn declare_driver(home: &Path) {
    let [command, package] = LAUNCH;
    let servers = json!({"mcpServers": {"playwright": {"command": command, "args": [package]}}});
    std::fs::write(home.join(".claude.json"), servers.to_string()).expect("claude state");
    std::fs::create_dir(home.join(".cursor")).expect("cursor folder");
    std::fs::write(home.join(".cursor/mcp.json"), servers.to_string()).expect("cursor servers");
    std::fs::create_dir(home.join(".codex")).expect("codex folder");
    std::fs::write(
        home.join(".codex/config.toml"),
        format!("[mcp_servers.playwright]\ncommand = \"{command}\"\nargs = [\"{package}\"]\n"),
    )
    .expect("codex config");
}

fn payload(tool: &Tool, call: &Call, session: &str) -> Value {
    if tool.harness == "cursor" {
        return json!({
            "hook_event_name": "beforeMCPExecution",
            "session_id": session,
            "tool_name": call.tool,
            "tool_input": call.input,
            "command": LAUNCH.join(" "),
        });
    }
    json!({
        "hook_event_name": "PreToolUse",
        "session_id": session,
        "permission_mode": "default",
        "tool_name": format!("mcp__{}__{}", tool.server, call.tool),
        "tool_input": call.input,
    })
}

struct Desk {
    folder: tempfile::TempDir,
    admitted: AdmittedPolicySnapshot,
}

impl Desk {
    fn new() -> Self {
        let folder = tempfile::tempdir().expect("desk");
        for name in ["guard", "home", "project"] {
            std::fs::create_dir(folder.path().join(name)).expect("folder");
        }
        declare_driver(&folder.path().join("home"));
        let mut shipped = policy("warn");
        shipped.risk_actions = posture_risk_actions("protected").expect("shipped posture");
        let admitted = AdmittedPolicySnapshot::new(snapshot(shipped)).expect("snapshot");
        Self { folder, admitted }
    }

    fn envelope(&self, tool: &Tool, event: &str, payload: &Value) -> GuardHookEnvelopeV2 {
        let folder = |name: &str| self.folder.path().join(name);
        serde_json::from_value(json!({
            "schema": "guard-hook-envelope.v2",
            "harness": tool.harness,
            "event": event,
            "raw_payload": payload,
            "policy_generation": 0,
            "policy_snapshot": {},
            "source": {
                "home_dir": folder("home"),
                "guard_home": folder("guard"),
                "cwd": folder("project"),
            },
        }))
        .expect("envelope")
    }

    fn action(&self, tool: &Tool, call: &Call, session: &str) -> String {
        let mut envelope = self.envelope(tool, "PreToolUse", &payload(tool, call, session));
        evaluate_pre_tool_chain(
            &mut envelope,
            &tool.harness,
            "PreToolUse",
            Some(&self.admitted),
        )
        .expect("verdict")
        .minimum_action
    }

    /// The step ran, and Guard reads what the browser answered.
    fn ran(&self, tool: &Tool, call: &Call, session: &str, answer: &Value) {
        let mut payload = payload(tool, call, session);
        if tool.harness == "cursor" {
            payload["hook_event_name"] = json!("afterMCPExecution");
            payload["result_json"] = json!(json!({ "content": answer }).to_string());
        } else {
            payload["hook_event_name"] = json!("PostToolUse");
            payload["tool_response"] = answer.clone();
        }
        let envelope = self.envelope(tool, "PostToolUse", &payload);
        crate::browser_leak::feed::note(&envelope, &tool.harness, "PostToolUse", &json!({}));
    }
}

/// The calls of one session: single steps, and a batch now and then where the tool has one.
fn session_calls(
    mix: &Mix,
    tool: &Tool,
    group: &Sessions,
    sent: &mut BTreeMap<String, usize>,
    done: &mut usize,
) -> Vec<(usize, Call)> {
    let mut opened = 0;
    let steps: Vec<Call> = (0..group.steps)
        .map(|_| {
            let mut call = tool.calls[&next_kind(mix, sent, *done)].clone();
            *done += 1;
            if call.input["url"] == "{page}" {
                let site = &group.sites[opened % group.sites.len()];
                let path = &mix.paths[opened % mix.paths.len()];
                call.input["url"] = json!(format!("{site}{path}"));
                opened += 1;
            }
            call
        })
        .collect();
    let Some(batch) = &tool.batch else {
        return steps.into_iter().map(|call| (1, call)).collect();
    };
    let mut calls = Vec::new();
    for run in steps.chunks(mix.batches.every) {
        let (batched, alone) = run.split_at(mix.batches.steps.min(run.len()));
        let actions: Vec<Value> = batched
            .iter()
            .map(|call| json!({"name": call.tool, "input": call.input}))
            .collect();
        let whole = Call {
            tool: batch.clone(),
            input: json!({"actions": actions}),
        };
        calls.push((batched.len(), whole));
        calls.extend(alone.iter().map(|call| (1, call.clone())));
    }
    calls
}

/// What a product browser says: the page's text and its own list of tabs, as recorded.
#[derive(Default)]
struct Browser {
    page: String,
    opens: usize,
    /// The public driver's tabs, and the one in front, whose page is `page`.
    tabs: Vec<String>,
    front: usize,
}

impl Browser {
    /// What the public driver says. Only some tools name the page, in the driver's own section.
    fn driver_answer(&mut self, call: &Call) -> Value {
        if self.tabs.is_empty() {
            self.tabs.push("about:blank".to_owned());
        }
        if let Some(url) = call.input["url"].as_str() {
            url.clone_into(&mut self.tabs[self.front]);
        }
        if call.tool == "browser_tabs" {
            match call.input["action"].as_str() {
                Some("new") => {
                    self.tabs.push("about:blank".to_owned());
                    self.front = self.tabs.len() - 1;
                }
                Some("select") => {
                    let index = call.input["index"].as_u64().expect("a tab") as usize;
                    if index >= self.tabs.len() {
                        let error = "### Error\nError: Tab not found";
                        return json!([{"type": "text", "text": error}]);
                    }
                    self.front = index;
                }
                _ => {}
            }
        }
        self.page.clone_from(&self.tabs[self.front]);
        let named = [
            "browser_navigate",
            "browser_snapshot",
            "browser_click",
            "browser_type",
            "browser_press_key",
            "browser_fill_form",
            "browser_mouse_wheel",
        ];
        let text = match named.contains(&call.tool.as_str()) {
            true => format!(
                "### Page state\n- Page URL: {}\n- Page Title: Page",
                self.page
            ),
            false => "### Result\nDone".to_owned(),
        };
        json!([{"type": "text", "text": text}])
    }

    fn answer(&mut self, tool: &Tool, call: &Call) -> Option<Value> {
        let batch: Vec<(&str, &Value)> = match call.input["actions"].as_array() {
            Some(parts) => parts
                .iter()
                .map(|part| (part["name"].as_str().unwrap_or_default(), &part["input"]))
                .collect(),
            None => vec![(call.tool.as_str(), &call.input)],
        };
        let pane = tool.id.ends_with("desktop-pane");
        if !pane && !tool.id.ends_with("chrome") {
            return Some(self.driver_answer(call));
        }
        let (last, input) = *batch.last()?;
        for (name, input) in &batch {
            if let ("navigate", Some(url)) = (*name, input["url"].as_str()) {
                url.clone_into(&mut self.page);
                self.opens += 1;
            }
        }
        let text = |text: String| json!({"type": "text", "text": text});
        // Measured: a quarter of the pane's own opens answer with the tab's id and no address.
        if pane && batch.len() == 1 && input["url"].is_string() && self.opens % 4 == 0 {
            return Some(json!([text(
                json!({"serverId": "s", "tabId": "1", "navOk": true}).to_string()
            )]));
        }
        let page = text("Body text".into());
        if last == "resize_window" || last.starts_with("tabs_") || last.starts_with("preview_") {
            return Some(json!([page]));
        }
        let list = format!(
            "Tab Context:\n- Executed on tabId: 1\n- Available tabs:\n  • tabId 1: \"Page\" (\"{}\")",
            self.page
        );
        Some(match pane && call.input["actions"].is_array() {
            true => json!([page, text(format!("Body text\n{list}"))]),
            false => json!([page, text(list)]),
        })
    }
}

fn replay(mix: &Mix, tool: &Tool) -> Tally {
    let desk = Desk::new();
    let (mut tally, mut sent, mut done) = (Tally::default(), BTreeMap::new(), 0);
    for (at, group) in mix.sessions.iter().enumerate() {
        for turn in 0..group.count {
            let session = format!("{}-{at}-{turn}", tool.id);
            let mut browser = Browser::default();
            for (steps, call) in session_calls(mix, tool, group, &mut sent, &mut done) {
                tally.steps += steps;
                let action = desk.action(tool, &call, &session);
                if let Some(answer) = browser.answer(tool, &call) {
                    // The person said yes to what was asked.
                    desk.ran(tool, &call, &session, &answer);
                }
                match action.as_str() {
                    "allow" | "warn" => {}
                    "review" | "require-reapproval" => {
                        if std::env::var_os("MIX_ASKS").is_some() {
                            println!("ask {} {} {}", tool.id, call.tool, call.input);
                        }
                        tally.asks += 1;
                    }
                    _ => tally.refused += 1,
                }
            }
        }
    }
    tally
}

#[test]
fn a_day_of_browser_work_asks_no_more_than_the_checked_in_number() {
    let mix: Mix = serde_json::from_str(MIX).expect("work mix");
    assert_eq!(mix.steps_per_1000.values().sum::<usize>(), 1000);
    let measured: BTreeMap<String, Tally> = std::thread::scope(|scope| {
        let lanes: Vec<_> = mix
            .tools
            .iter()
            .map(|tool| (tool.id.clone(), scope.spawn(|| replay(&mix, tool))))
            .collect();
        lanes
            .into_iter()
            .map(|(id, lane)| (id, lane.join().expect("lane")))
            .collect()
    });
    let steps: usize = measured.values().map(|tally| tally.steps).sum();
    assert_eq!(steps, 5600);
    let rates: BTreeMap<String, Rate> = measured
        .iter()
        .map(|(id, tally)| (id.clone(), tally.rate()))
        .collect();
    println!("asks per 1,000 steps: {rates:?}");
    for (id, rate) in &rates {
        let ceiling = mix.ceiling_per_1000.get(id);
        assert!(
            ceiling.is_some_and(|most| rate.asks <= most.asks && rate.refused <= most.refused),
            "{id} now stops more often: {rate:?}, checked in {ceiling:?}"
        );
    }
    assert_eq!(
        rates, mix.ceiling_per_1000,
        "Guard asks less often now: lower the checked-in numbers to these"
    );
}

/// SBP-T005: naming the pane's batch, tab and preview tools must not make one of them quieter than
/// a tool no profile names.
#[test]
fn a_newly_named_pane_tool_is_judged_like_one_nobody_named() {
    let desk = Desk::new();
    let pane = Tool {
        id: "pane".into(),
        harness: "claude-code".into(),
        server: "Claude_Browser".into(),
        batch: None,
        calls: BTreeMap::new(),
    };
    let step = |tool: &str, input: &Value| {
        let call = Call {
            tool: tool.into(),
            input: input.clone(),
        };
        desk.action(&pane, &call, "pane-tools")
    };
    for (tool, input) in [
        (
            "browser_batch",
            json!({"actions": [{"name": "read_page", "input": {"tabId": 1}}]}),
        ),
        ("preview_list", json!({})),
        ("preview_logs", json!({"serverId": "one"})),
        ("preview_start", json!({"name": "web"})),
        ("preview_start", json!({"url": "https://shop.example"})),
        ("preview_stop", json!({"serverId": "one"})),
        ("tabs_close", json!({"tabId": 1})),
        ("tabs_context", json!({})),
        ("tabs_create", json!({})),
        ("tabs_select", json!({"tabId": 1})),
    ] {
        let unnamed = step("tool_nobody_named", &input);
        assert!(
            matches!(unnamed.as_str(), "review" | "require-reapproval"),
            "an unnamed tool keeps its review: {unnamed}"
        );
        assert_eq!(step(tool, &input), unnamed, "{tool} {input}");
    }
}
