//! What a chat goes on with after a summary, and how often it is sent again.

use super::*;

fn summary() -> String {
    line(&json!({"timestamp": stamp(), "type": "compacted", "payload": {}}))
}

fn boundary() -> String {
    line(&json!({"timestamp": stamp(), "type": "system", "subtype": "compact_boundary"}))
}

fn after(files: &Files, harness: &str) -> (u64, u64) {
    let totals = week(files, harness)["totals"].clone();
    (
        totals["after_summary_tokens"].as_u64().unwrap(),
        totals["after_summary_requests"].as_u64().unwrap(),
    )
}

#[test]
fn requests_before_the_first_summary_do_not_count() {
    let homes = homes();
    let at = stamp();
    let text = codex_usage(20_000, 0, 5, &at) + &codex_usage(90_000, 80_000, 5, &at);
    std::fs::write(homes.rollouts.join("rollout-a.jsonl"), text).unwrap();
    let files = scan_now(&homes);
    assert_eq!(after(&files, "codex"), (0, 0));
    assert!(!render(&summarize(&files, today()), &Value::Null).contains("After a summary"));
}

#[test]
fn every_request_after_a_summary_sends_its_first_size_again() {
    let homes = homes();
    let at = stamp();
    let text = [
        codex_usage(90_000, 0, 5, &at),
        summary(),
        codex_usage(30_000, 10_000, 5, &at),
        codex_usage(50_000, 30_000, 5, &at),
        summary(),
        codex_usage(40_000, 0, 5, &at),
        // The app took something out of the chat without a summary.
        codex_usage(35_000, 0, 5, &at),
    ]
    .concat();
    std::fs::write(homes.rollouts.join("rollout-a.jsonl"), text).unwrap();
    let files = scan_now(&homes);
    assert_eq!(
        after(&files, "codex"),
        (30_000 + 30_000 + 40_000 + 35_000, 4)
    );
    // 135,000 of 245,000 tokens (55.1%), over four requests.
    let printed = render(&summarize(&files, today()), &Value::Null);
    assert!(
        printed.contains(
            "After a summary, each request sent again what its chat went on with: about 34,000 tokens, at most 56% of all input."
        ),
        "{printed}"
    );
}

#[test]
fn a_chat_read_in_two_parts_keeps_the_size_it_went_on_with() {
    let homes = homes();
    let at = stamp();
    let path = homes.rollouts.join("rollout-a.jsonl");
    std::fs::write(&path, codex_usage(90_000, 0, 5, &at) + &summary()).unwrap();
    assert_eq!(after(&scan_now(&homes), "codex"), (0, 0));
    append(&path, &codex_usage(30_000, 0, 5, &at));
    assert_eq!(after(&scan_now(&homes), "codex"), (30_000, 1));
    append(&path, &codex_usage(70_000, 0, 5, &at));
    assert_eq!(after(&scan_now(&homes), "codex"), (60_000, 2));
}

#[test]
fn claude_code_counts_cached_input_and_leaves_helper_agents_out() {
    let homes = homes();
    let mut helper: Value =
        serde_json::from_str(&claude("msg_help", 1, 5_000, 0, 2, "claude-test")).unwrap();
    helper["isSidechain"] = json!(true);
    let text = [
        claude("msg_one", 10, 150_000, 0, 7, "claude-test"),
        boundary(),
        line(&helper),
        claude("msg_syn", 0, 0, 0, 0, "<synthetic>"),
        claude("msg_two", 10, 20_000, 60_000, 7, "claude-test"),
        claude("msg_two", 10, 20_000, 60_000, 7, "claude-test"),
        claude("msg_three", 10, 90_000, 500, 7, "claude-test"),
    ]
    .concat();
    std::fs::write(homes.projects.join("session-1.jsonl"), text).unwrap();
    assert_eq!(after(&scan_now(&homes), "claude-code"), (160_020, 2));
}

#[test]
fn a_helper_agents_summary_does_not_change_the_main_chat() {
    let homes = homes();
    let mut helper: Value = serde_json::from_str(&boundary()).unwrap();
    helper["isSidechain"] = json!(true);
    let path = homes.projects.join("session-1.jsonl");
    // The main chat was never summed up, so the helper's summary says nothing about it.
    let start = claude("msg_one", 10, 40_000, 0, 7, "claude-test") + &line(&helper);
    std::fs::write(
        &path,
        start + &claude("msg_two", 10, 50_000, 0, 7, "claude-test"),
    )
    .unwrap();
    let files = scan_now(&homes);
    assert_eq!(after(&files, "claude-code"), (0, 0));
    assert_eq!(week(&files, "claude-code")["totals"]["compactions"], 1);
    // Later the main chat is summed up, and a second helper summary keeps its size.
    append(&path, &boundary());
    append(&path, &claude("msg_three", 0, 20_000, 0, 7, "claude-test"));
    append(&path, &line(&helper));
    append(&path, &claude("msg_four", 0, 90_000, 0, 7, "claude-test"));
    assert_eq!(after(&scan_now(&homes), "claude-code"), (40_000, 2));
}

#[test]
fn records_an_older_guard_counted_are_read_again() {
    let homes = homes();
    let at = stamp();
    let text = codex_usage(90_000, 0, 5, &at) + &summary() + &codex_usage(30_000, 0, 5, &at);
    std::fs::write(homes.rollouts.join("rollout-a.jsonl"), text).unwrap();
    scan_now(&homes);
    let cache = homes.guard.join(CACHE_NAME);
    let mut held: Value = serde_json::from_slice(&std::fs::read(&cache).unwrap()).unwrap();
    held["version"] = json!(1);
    for (_, entry) in held["files"].as_object_mut().unwrap() {
        entry.as_object_mut().unwrap().remove("restart");
        for (_, day) in entry["days"].as_object_mut().unwrap() {
            day["after_summary_tokens"] = json!(0);
            day["after_summary_requests"] = json!(0);
        }
    }
    std::fs::write(&cache, held.to_string()).unwrap();
    assert_eq!(after(&scan_now(&homes), "codex"), (30_000, 1));
}
