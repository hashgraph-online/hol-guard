use super::*;
use crate::browser_grant_scope::site_grant_selectors;

const RISKS: [&str; 2] = ["browser_interaction", "browser_shared_profile"];

fn digest(seed: char) -> String {
    seed.to_string().repeat(64)
}

/// A filed call in a browser attached in `mode`, as every attach style files it: the browser's
/// consent prompt and an extension bridge file `shared`, a debugging address `remote-debugging`.
fn call(mode: &str, tool: &str) -> Value {
    json!({
        "version": 1,
        "intent": "browser.interact",
        "operation": tool,
        "verb": "click",
        "action_class": "browser.interact.click",
        "target_origin": "https://shop.example.test",
        "mcp_tool_name": tool,
        "driver_identity_hash": digest('a'),
        "session_ref_digest": digest('b'),
        "profile_mode": mode,
    })
}

fn fields(intent: &Value) -> &Map<String, Value> {
    intent.as_object().expect("intent")
}

fn selector(part: &str) -> String {
    format!("{SITE_GRANT_PREFIX}{}:{part}", digest('a'))
}

fn session_gate() -> String {
    selector(&format!("own:session:{}", digest('b')))
}

fn always_gate() -> String {
    selector("own:always")
}

fn answered(selectors: &[String], saved: &[String]) -> bool {
    let mut gate = Gate::default();
    selectors.iter().any(|selector| {
        gate.reads(selector) && saved.contains(selector) && gate.answered_by(selector)
    })
}

#[test]
fn every_own_profile_has_both_gates_and_no_other_profile_has_one() {
    for mode in OWN_PROFILES {
        let intent = call(mode, "browser_click");
        assert_eq!(
            gate_selectors(fields(&intent)),
            [session_gate(), always_gate()],
            "{mode}"
        );
        assert_eq!(gate_targets(fields(&intent), true), GATE_TARGETS, "{mode}");
    }
    for mode in ["isolated", "persistent-agent", "unknown", ""] {
        let intent = call(mode, "browser_click");
        assert!(gate_selectors(fields(&intent)).is_empty(), "{mode}");
        assert!(gate_targets(fields(&intent), true).is_empty(), "{mode}");
    }
}

#[test]
fn a_gate_is_bound_to_its_driver_and_session() {
    let mut intent = call("shared", "browser_click");
    intent["session_ref_digest"] = json!("not a digest");
    assert_eq!(gate_selectors(fields(&intent)), [always_gate()]);
    assert_eq!(gate_targets(fields(&intent), true), [GATE_ALWAYS_TARGET]);
    intent["session_ref_digest"] = json!(digest('c'));
    assert!(!gate_selectors(fields(&intent)).contains(&session_gate()));
    intent["driver_identity_hash"] = json!(digest('d'));
    assert!(!gate_selectors(fields(&intent)).contains(&always_gate()));
    intent["driver_identity_hash"] = Value::Null;
    assert!(gate_selectors(fields(&intent)).is_empty());
    assert_eq!(gate_selector(fields(&intent), "session-site"), None);
}

#[test]
fn a_durable_site_grant_counts_only_behind_an_open_gate() {
    let intent = call("shared", "browser_click");
    let selectors = site_grant_selectors(&intent, &RISKS);
    assert_eq!(selectors[..2], [session_gate(), always_gate()]);
    let durable: Vec<String> = selectors
        .iter()
        .filter(|selector| needs_gate(selector))
        .cloned()
        .collect();
    let session_site = selectors
        .iter()
        .find(|selector| !is_gate(selector) && !needs_gate(selector))
        .cloned()
        .expect("session site");
    assert!(!durable.is_empty());
    assert!(!answered(&selectors, &durable));
    assert!(!answered(&selectors, &[session_gate()]));
    assert!(!answered(&selectors, &[always_gate()]));
    assert!(answered(&selectors, &[session_site]));
    for gate in [session_gate(), always_gate()] {
        let mut saved = durable.clone();
        saved.push(gate);
        assert!(answered(&selectors, &saved));
    }
}

#[test]
fn a_page_list_is_answered_by_no_gate_and_by_no_durable_site() {
    for tool in PAGE_LISTS {
        for origin in [Value::Null, json!("https://shop.example.test")] {
            let mut intent = call("remote-debugging", tool);
            intent["target_origin"] = origin;
            let selectors = site_grant_selectors(&intent, &RISKS);
            assert!(!selectors
                .iter()
                .any(|selector| is_gate(selector) || needs_gate(selector)));
            assert!(!answered(&selectors, &[session_gate(), always_gate()]));
        }
    }
}

#[test]
fn no_gate_reaches_a_high_stakes_step() {
    for risk in [
        "browser_high_stakes",
        "browser_script",
        "browser_typed_secret",
        "browser_special_address",
    ] {
        for tool in ["browser_click", "list_pages"] {
            let selectors = site_grant_selectors(
                &call("shared", tool),
                &["browser_interaction", "browser_shared_profile", risk],
            );
            assert!(selectors.is_empty(), "{risk} {tool}");
        }
    }
}

#[test]
fn a_dirty_surface_or_another_tier_gets_no_gate() {
    let intent = call("shared", "browser_click");
    let durable = vec![selector("verb:click:site:shop:profile:shared")];
    for (tier, clean) in [
        (GrantTier::SharedSession, false),
        (GrantTier::Routine, true),
    ] {
        assert_eq!(
            gated(fields(&intent), tier, clean, durable.clone()),
            durable
        );
    }
    assert_eq!(
        gated(fields(&intent), GrantTier::SharedSession, true, durable).len(),
        3
    );
}

#[test]
fn an_open_gate_or_a_call_with_no_site_is_offered_no_gate() {
    let mut intent = call("shared", "browser_click");
    assert!(gate_targets(fields(&intent), false).is_empty());
    assert!(gate_targets(fields(&call("shared", "list_pages")), true).is_empty());
    intent[GATE_FIELD] = json!(OPEN);
    assert!(gate_targets(fields(&intent), true).is_empty());
    intent[GATE_FIELD] = json!(CLOSED);
    assert_eq!(gate_targets(fields(&intent), true), GATE_TARGETS);
}

#[test]
fn gates_are_read_first() {
    let site = selector("verb:example:profile:shared");
    let mut selectors = vec![site.clone(), always_gate(), session_gate()];
    gates_first(&mut selectors);
    assert_eq!(selectors, [always_gate(), session_gate(), site]);
}

#[test]
fn the_gate_is_filed_closed_without_a_saved_grant_and_only_for_an_own_browser() {
    let home = tempfile::tempdir().expect("home");
    let mut own = call("shared", "browser_click");
    file_gate(home.path(), "codex", &mut own);
    assert_eq!(own[GATE_FIELD], CLOSED);
    let mut other = call("isolated", "browser_click");
    other[GATE_FIELD] = json!(OPEN);
    file_gate(home.path(), "codex", &mut other);
    assert!(other.get(GATE_FIELD).is_none());
}

#[test]
fn a_setup_that_skips_the_browser_prompt_is_flagged_by_name_only() {
    for name in ["PLAYWRIGHT_MCP_EXTENSION_TOKEN", "extension_token"] {
        let mut intent = call("shared", "browser_click");
        file_skips_prompt(&mut intent, [name]);
        assert_eq!(intent[SKIPS_PROMPT_FIELD], true, "{name}");
        assert!(!intent.to_string().contains(name));
    }
    for name in ["PATH", "EXTENSION", "API_TOKEN", "EXTENSION_TOKENS", ""] {
        let mut intent = call("shared", "browser_click");
        file_skips_prompt(&mut intent, [name]);
        assert!(intent.get(SKIPS_PROMPT_FIELD).is_none(), "{name}");
    }
    let mut isolated = call("isolated", "browser_click");
    file_skips_prompt(&mut isolated, ["PLAYWRIGHT_MCP_EXTENSION_TOKEN"]);
    assert!(isolated.get(SKIPS_PROMPT_FIELD).is_none());
}
