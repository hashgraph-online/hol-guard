#![cfg(unix)]

//! `cd ../<dir> && <run>` names the same directory as its absolute spelling.
//! The absolute spelling ran contained while the climb was reviewed, for a
//! neighbouring checkout, a folder below one, and a step back up from a
//! subfolder of the session's own repository. The climb now reaches the
//! checks in its absolute spelling, the sink resolves it to that directory,
//! and a climb that leaves every repository keeps its review.

use crate::pretool_home_layout_reads::{decide, layout};
use std::path::{Path, PathBuf};

const CONTAINED: &str = "native_workspace_containment_required";

/// A mismatch when `command` does not run in the workspace sandbox. A host
/// without the sandbox cannot contain anything, so it reports none.
fn contained(cwd: &Path, home: &Path, command: &str) -> Option<String> {
    if !guard_command::pretool::workspace_sandbox_available() {
        return None;
    }
    let result = decide(cwd, home, command);
    (result.reason_code != CONTAINED)
        .then(|| format!("{command}: {} {}", result.decision, result.reason_code))
}

#[test]
fn a_relative_climb_runs_where_its_absolute_spelling_runs() {
    let layout = layout("relative-climb");
    let repo = layout.org.join("app-portal");
    let sibling = layout.org.join("service-api");
    for dir in [&repo, &sibling] {
        std::fs::create_dir_all(dir.join("rust")).unwrap();
        std::fs::write(
            dir.join("rust/Cargo.toml"),
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(dir.join("rust/Cargo.lock"), "version = 3\n").unwrap();
    }
    std::fs::write(
        sibling.join("package.json"),
        "{\"name\":\"svc\",\"scripts\":{\"test\":\"node t.js\"}}\n",
    )
    .unwrap();
    std::fs::write(sibling.join("Makefile"), "test:\n\ttrue\n").unwrap();
    let from_repo = [
        "cd ../service-api && npm test",
        "cd ../service-api && make test",
        "cd ../service-api/rust && cargo test -q --lib",
        "cd ../service-api && cargo test -q --manifest-path rust/Cargo.toml",
        "cd ../service-api/rust && cargo build -q 2>&1 | tail -20",
    ];
    // A package script runs contained only where the host can run the
    // package manager in the sandbox, so `npm test` is held to whatever its
    // absolute spelling gets; the other runs must be contained.
    let mut failures: Vec<String> = from_repo[1..]
        .iter()
        .filter_map(|command| contained(&repo, &layout.home, command))
        .collect();
    let absolute = from_repo[0].replace("../service-api", sibling.to_str().unwrap());
    let (climbed, spelled) = (
        decide(&repo, &layout.home, from_repo[0]),
        decide(&repo, &layout.home, &absolute),
    );
    if (climbed.decision.as_str(), climbed.reason_code.as_str())
        != (spelled.decision.as_str(), spelled.reason_code.as_str())
    {
        failures.push(format!(
            "{}: {} {} but {absolute}: {} {}",
            from_repo[0],
            climbed.decision,
            climbed.reason_code,
            spelled.decision,
            spelled.reason_code
        ));
    }
    let from_rust = "cd .. && cargo test -q --manifest-path rust/Cargo.toml";
    failures.extend(contained(&repo.join("rust"), &layout.home, from_rust));
    let from_src = "cd ../rust && cargo test -q";
    failures.extend(contained(&repo.join("src"), &layout.home, from_src));

    // The sink resolves each climb to the directory its absolute spelling names.
    // It passes no separate cwd: the request it runs is bound to a hook `cwd`
    // equal to its workspace, so the climb is read from the workspace.
    let plans: [(&Path, &str, PathBuf); 3] = [
        (&repo, from_repo[0], sibling.clone()),
        (&repo, from_repo[2], sibling.join("rust")),
        (&repo.join("rust"), from_rust, repo.clone()),
    ];
    for (cwd, command, directory) in plans {
        let cwd = cwd.to_str().unwrap();
        let answer = guard_command::pretool::contained_wrapper_plan(
            command,
            cwd,
            None,
            layout.home.to_str(),
            None,
        );
        match answer.plan {
            Some(plan) if Path::new(&plan.directory) == directory => {}
            other => failures.push(format!("{command}: {other:?} {:?}", answer.refusal)),
        }
    }

    // A climb out of every repository, into a credential folder, or through
    // a write that leaves the workspace keeps its review.
    std::fs::create_dir_all(layout.home.join(".ssh")).unwrap();
    let held = [
        (layout.org.clone(), "cd .. && npm test"),
        (repo.clone(), "cd ../.. && make test"),
        (layout.home.join("Code"), "cd ../.ssh && make test"),
        (repo.clone(), "cd ../service-api && rm -rf rust"),
        (
            repo.clone(),
            "cd ../service-api && npm test && rm -rf ~/notes",
        ),
    ];
    for (cwd, command) in held {
        let result = decide(&cwd, &layout.home, command);
        if result.decision == "allow" || result.reason_code == CONTAINED {
            failures.push(format!("{command}: ran from {}", cwd.display()));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}
