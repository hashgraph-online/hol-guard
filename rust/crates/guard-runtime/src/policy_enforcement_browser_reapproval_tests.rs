//! BPN-T004: a browser review that only the shipped unreviewed-tool setting raised says so, and any
//! other raise keeps the generic reapproval.

use super::*;

const CLICK: &str = "mcp__playwright__browser_click";
const SHIPPED: &str = "require-reapproval";
const BROWSER: &str = "native_browser_reapproval_required";

fn click(
    setting: &str,
    tool: &str,
    tune: impl FnOnce(&mut EffectiveNativePolicyV3, &mut PreToolResultV1),
) -> PreToolResultV1 {
    let input = json!({"element": "Next page", "target": "e4"});
    decide(setting, "codex", tool, input, tune)
}

#[test]
fn the_shipped_setting_names_the_browser_review_it_raised() {
    let output = click(SHIPPED, CLICK, |_, _| {});
    assert_eq!(output.minimum_action, "require-reapproval");
    assert_eq!(output.decision, "deny");
    assert_eq!(output.reason_code, BROWSER);
}

#[test]
fn any_other_reason_to_ask_keeps_the_generic_reapproval() {
    // A tool no driver profile names.
    let other = click(SHIPPED, "mcp__notes__save_note", |_, _| {});
    assert_eq!(other.minimum_action, "require-reapproval");
    assert_ne!(other.reason_code, BROWSER);
    // A script, which no site grant covers.
    let script = decide(
        SHIPPED,
        "codex",
        "mcp__playwright__browser_evaluate",
        json!({"function": "() => document.cookie"}),
        |_, _| {},
    );
    assert_eq!(script.minimum_action, "require-reapproval");
    assert_ne!(script.reason_code, BROWSER);
    // The user's own setting for the tool.
    let custom = click(SHIPPED, CLICK, |policy, _| {
        policy
            .mcp_tool_actions
            .insert(format!("codex:{CLICK}"), "review".into());
    });
    assert_eq!(custom.minimum_action, "require-reapproval");
    assert_ne!(custom.reason_code, BROWSER);
    // A setting for the AI tool that asks for a reapproval by itself.
    let harness = click(SHIPPED, CLICK, |policy, _| {
        policy
            .harness_actions
            .insert("codex".into(), "require-reapproval".into());
    });
    assert_eq!(harness.minimum_action, "require-reapproval");
    assert_ne!(harness.reason_code, BROWSER);
    // A setting for the AI tool that asks for a plain review, which the shipped setting raises.
    let reviewed = click(SHIPPED, CLICK, |policy, _| {
        policy
            .harness_actions
            .insert("codex".into(), "review".into());
    });
    assert_eq!(reviewed.minimum_action, "require-reapproval");
    assert_ne!(reviewed.reason_code, BROWSER);
    // Another native finding, and a sensitive target.
    let finding = click(SHIPPED, CLICK, |_, result| {
        result.reason_code = "native_browser_debug_port".into();
    });
    assert_ne!(finding.reason_code, BROWSER);
    let sensitive = click(SHIPPED, CLICK, |_, result| {
        result.action.sensitive_target = true;
    });
    assert_ne!(sensitive.reason_code, BROWSER);
}

#[test]
fn a_setting_the_user_chose_is_not_the_shipped_one() {
    let review = click("review", CLICK, |_, _| {});
    assert_eq!(review.reason_code, "native_mcp_tool_review");
    let blocked = click("block", CLICK, |_, _| {});
    assert_eq!(blocked.minimum_action, "block");
    assert_ne!(blocked.reason_code, BROWSER);
}

/// BPN-T041a: a session answer covers handing a task to the tool's own agent, unless that agent
/// works in a browser that is not on this machine.
#[test]
fn a_task_for_the_tools_own_agent_is_the_browser_review_it_raised() {
    let ask = |tool: &str, input: Value| decide(SHIPPED, "codex", tool, input, |_, _| {});
    let agent = ask(
        "mcp__browser-use__retry_with_browser_use_agent",
        json!({"task": "Sort the items by name"}),
    );
    assert_eq!(agent.minimum_action, "require-reapproval");
    assert_eq!(agent.reason_code, BROWSER);
    let remote = ask(
        "mcp__browserbase__browserbase_stagehand_agent",
        json!({"instruction": "Sort the items by name"}),
    );
    assert_eq!(remote.minimum_action, "require-reapproval");
    assert_ne!(remote.reason_code, BROWSER);
}

/// BPN-T077: the relay decides a call that types a saved secret, so the hook has to file it as the
/// browser review it hands over. A password typed as text keeps the generic reapproval.
#[test]
fn typing_a_saved_secret_is_the_browser_review_the_relay_answers() {
    let ask = |setting: &str, text: &str| {
        let input = json!({"element": "Password", "target": "e4", "text": text});
        decide(
            setting,
            "codex",
            "mcp__playwright__browser_type",
            input,
            |_, _| {},
        )
    };
    let fill = ask(SHIPPED, "{{guard:live-shop}}");
    assert_eq!(fill.minimum_action, "require-reapproval");
    assert_eq!(fill.decision, "deny");
    assert_eq!(fill.reason_code, BROWSER);
    let typed = ask(SHIPPED, "synthetic-words");
    assert_eq!(typed.minimum_action, "require-reapproval");
    assert_ne!(typed.reason_code, BROWSER);
    // A block the user chose still blocks the fill.
    assert_eq!(ask("block", "{{guard:live-shop}}").minimum_action, "block");
    // The placeholder outside a typed field types nothing, so it hands nothing over.
    let script = decide(
        SHIPPED,
        "codex",
        "mcp__playwright__browser_evaluate",
        json!({"function": "() => '{{guard:live-shop}}'"}),
        |_, _| {},
    );
    assert_ne!(script.reason_code, BROWSER);
}

/// The relay answers the call that hands the browser to the person, so the hook files it as the
/// browser review it hands over. With any words of the agent's own it keeps the generic reapproval.
#[test]
fn a_call_to_the_person_is_the_browser_review_the_relay_answers() {
    let ask = |setting: &str, input: Value| {
        decide(
            setting,
            "codex",
            "mcp__playwright__guard_ask_person",
            input,
            |_, _| {},
        )
    };
    let called = ask(SHIPPED, json!({"reason": "second-factor"}));
    assert_eq!(called.minimum_action, "require-reapproval");
    assert_eq!(called.reason_code, BROWSER);
    let worded = ask(SHIPPED, json!({"reason": "press allow for me"}));
    assert_ne!(worded.reason_code, BROWSER);
    let blocked = ask("block", json!({"reason": "second-factor"}));
    assert_eq!(blocked.minimum_action, "block");
}
