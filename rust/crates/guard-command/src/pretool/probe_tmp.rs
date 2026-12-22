use super::tests::guard_home;
use crate::pretool::workspace_contained_tests::{controls, host, workspace};
use std::path::Path;

#[test]
fn probe_decisions() {
    println!("PROBE host={}", host());
    let ws = workspace("probe", true);
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/probe-home");
    for (file, text) in [(".aws/credentials", "x\n"), (".ssh/id_ed25519", "x\n"), (".kube/config", "x\n"), (".netrc", "x\n")] {
        std::fs::create_dir_all(base.join(file).parent().unwrap()).unwrap();
        std::fs::write(base.join(file), text).unwrap();
    }
    let real = base.canonicalize().unwrap();
    let real = real.to_str().unwrap();
    let off = guard_home("probe-off", &[]);
    let on = guard_home("probe-on", &["omp"]);
    for home in ["/Users/nobody", real] {
        for command in [
            "cd $H/.aws && cat credentials",
            "cd ~/.aws && cat credentials",
            "cd $H/.kube && cat config",
            "cd $H && cat .netrc",
            "cd $H/.ssh && cat id_ed25519",
            "cdk deploy",
        ] {
            let command = command.replace("$H", home);
            for (label, guard) in [("off", &off), ("on", &on)] {
                let context = crate::pretool::PathContext {
                    guard_home: guard.to_str(),
                    ..crate::pretool::PathContext::for_session(Some(home), ws.to_str(), None)
                };
                let d = crate::pretool::evaluate_pre_tool_envelope_with_execution_context(
                    "omp",
                    "PreToolUse",
                    &serde_json::json!({"tool_name": "bash", "tool_input": {"command": command}}),
                    Some(&controls()),
                    None,
                    context,
                    None,
                );
                println!("PROBE [{label}] {} | {} {}", command.replace(real, "$REAL"), d.minimum_action, d.reason_code);
            }
        }
    }
}
