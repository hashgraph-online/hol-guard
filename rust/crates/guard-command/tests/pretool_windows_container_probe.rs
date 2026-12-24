#![cfg(windows)]

//! Some Windows accounts may not make the private desktop a contained launch
//! needs. There a command keeps the decision it has with no sandbox, so the
//! user gets a review to answer instead of a refused run. The host's answer is
//! injected here, so both hold on any account.

#[path = "windows_chains/mod.rs"]
mod windows_chains;

use guard_command::pretool::windows_container::answering;
use windows_chains::*;

const SINKS: [&str; 5] = ["claude-code", "codex", "omp", "oh-my-pi", "pi"];
/// A harness with no Windows sandbox route: what Guard decides without one.
const NO_SANDBOX: &str = "cursor";

/// A run each of the two container routes takes: the workspace sandbox and
/// the read-only tool profile.
fn runs(work: &std::path::Path) -> [&'static str; 3] {
    touch(&work.join("node_modules/eslint/bin/eslint.js"));
    [
        "node node_modules/jest/bin/jest.js > calc.log 2>&1",
        "cd dashboard && ./node_modules/.bin/vite build 2>&1 | tail -15 && cd ..",
        "node node_modules/eslint/bin/eslint.js src",
    ]
}

#[test]
fn a_run_is_contained_only_where_the_container_can_start() {
    let (_fixture, home, work, _other) = project();
    for command in runs(&work) {
        let without = weighed(&home, &work, NO_SANDBOX, command);
        assert_eq!(without.0, "review", "{command}: {without:?}");
        for harness in SINKS {
            {
                let _host = answering(true);
                let verdict = weighed(&home, &work, harness, command);
                assert_eq!(
                    verdict.0, "sandbox-required",
                    "{harness}: {command}: {verdict:?}"
                );
            }
            let _host = answering(false);
            let verdict = weighed(&home, &work, harness, command);
            assert_eq!(verdict, without, "{harness}: {command}");
        }
    }
}

#[test]
fn a_dangerous_command_is_stopped_whatever_the_host_answers() {
    let (_fixture, home, work, _other) = project();
    for command in [
        "rm -rf ~/",
        "cat ~/.ssh/id_rsa",
        "node node_modules/jest/bin/jest.js && cat ~/.ssh/id_rsa",
        "node node_modules/jest/bin/jest.js && git push --force",
    ] {
        for harness in SINKS {
            let verdicts = [true, false].map(|answer| {
                let _host = answering(answer);
                weighed(&home, &work, harness, command)
            });
            assert_eq!(verdicts[0], verdicts[1], "{harness}: {command}");
            assert!(
                matches!(
                    verdicts[1].0.as_str(),
                    "review" | "require-reapproval" | "block"
                ),
                "{harness}: {command}: {verdicts:?}"
            );
        }
    }
}

#[test]
fn an_injected_answer_ends_with_its_scope() {
    let (_fixture, home, work, _other) = project();
    let command = runs(&work)[0];
    let host = weighed(&home, &work, "claude-code", command);
    {
        let _outer = answering(true);
        {
            let _inner = answering(false);
            assert!(!contained(&weighed(&home, &work, "claude-code", command)));
        }
        assert!(contained(&weighed(&home, &work, "claude-code", command)));
    }
    assert_eq!(weighed(&home, &work, "claude-code", command), host);
}
