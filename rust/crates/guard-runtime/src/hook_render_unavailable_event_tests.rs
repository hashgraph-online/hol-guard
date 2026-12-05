use serde_json::Map;

/// A resident that could not answer leaves the action blocked, and the text
/// tells the agent to retry the same action instead of rewriting a command
/// that did nothing wrong.
#[test]
fn an_unavailable_resident_asks_for_one_retry_of_the_same_action() {
    for harness in ["codex", "claude-code"] {
        let rendered = super::response(harness, "PreToolUse", false, &Map::new())
            .expect("the fallback renders")
            .to_string();
        assert!(
            rendered.contains("Retry the same action once"),
            "{harness}: {rendered}"
        );
        assert!(
            !rendered.contains("could not identify this hook event"),
            "{harness}: {rendered}"
        );
        assert!(
            rendered.contains("deny") || rendered.contains("block"),
            "{harness}: {rendered}"
        );
    }
}
