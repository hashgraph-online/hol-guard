use crate::git_helper_fixture::*;
use serde_json::json;

#[test]
fn zz_replay_payloads() {
    let Ok(input) = std::env::var("RP_IN") else {
        return;
    };
    let rows: Vec<(String, serde_json::Value, String)> =
        serde_json::from_str(&std::fs::read_to_string(input).unwrap()).unwrap();
    let home = std::env::var("HOME").unwrap();
    let controls = git_github_controls("default", "default");
    let mut out = Vec::new();
    for (harness, payload, cwd) in rows {
        let r = evaluate_for_guard_home(
            (harness.as_str(), "PreToolUse"),
            &payload,
            (Some(&controls), None),
            (Some(&home), Some(&cwd), true),
            // rustup puts ~/.cargo/bin ahead in this process, so take the stamped path.
            payload["guard_execution_environment"]["path"]
                .as_str()
                .map_or_else(|| std::env::var("PATH").unwrap(), str::to_owned),
            // A blank Guard home leaves the sandbox entry at its shipped default; unset turns it off.
            std::env::var("RP_GH").ok().as_deref(),
        );
        out.push(json!([r.minimum_action, r.reason_code, r.reason]));
    }
    std::fs::write(
        std::env::var("RP_OUT").unwrap(),
        serde_json::to_string(&out).unwrap(),
    )
    .unwrap();
}
