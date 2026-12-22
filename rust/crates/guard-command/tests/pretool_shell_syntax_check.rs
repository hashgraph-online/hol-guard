//! A shell syntax check (`bash -n script.sh`) parses one file and runs
//! nothing, so it is judged as a read of that file. Every spelling that runs
//! code, turns the check off or reads a protected file keeps its review.
#![cfg(unix)]

use crate::pretool_contained_wrappers::{classify, fixture};

const HARNESSES: [&str; 4] = ["claude-code", "codex", "omp", "zcode"];

fn scripts(root: &std::path::Path) {
    let project = root.join("project");
    std::fs::create_dir_all(project.join("scripts")).unwrap();
    std::fs::write(project.join("scripts/build.sh"), "#!/bin/sh\necho build\n").unwrap();
    std::fs::write(project.join("scripts/setup.zsh"), "print ready\n").unwrap();
    std::fs::write(project.join("configure"), "#!/bin/sh\necho configured\n").unwrap();
    std::fs::write(project.join(".env"), "SERVICE_MODE=local\n").unwrap();
}

#[test]
fn a_syntax_check_of_a_project_script_is_allowed() {
    let root = fixture();
    scripts(&root);
    for harness in HARNESSES {
        for command in [
            "bash -n scripts/build.sh",
            "sh -n scripts/build.sh",
            "zsh -n scripts/setup.zsh",
            "dash -n ./scripts/build.sh",
            "ksh -n configure",
            "bash -nv scripts/build.sh",
            "bash -n -e -u scripts/build.sh",
            "bash -n -- scripts/build.sh",
            "bash -n scripts/build.sh && echo syntax-ok",
            "bash -n scripts/build.sh 2>&1 | head -5",
            "sh -n configure; echo $?",
        ] {
            let result = classify(&root, harness, command);
            assert_eq!(
                result.minimum_action, "allow",
                "{harness}: {command} -> {}",
                result.reason_code
            );
        }
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_shell_run_that_can_execute_or_reads_a_protected_file_keeps_its_review() {
    let root = fixture();
    scripts(&root);
    for harness in HARNESSES {
        for command in [
            "bash scripts/build.sh",
            "bash -n +n scripts/build.sh",
            "bash -n -i scripts/build.sh",
            "bash -n -s scripts/build.sh",
            "bash -n -c 'echo hi'",
            "bash -n scripts/build.sh scripts/build.sh",
            "bash -n --rcfile scripts/build.sh scripts/build.sh",
            "bash -n .env",
            "BASH_ENV=scripts/build.sh bash -n scripts/build.sh",
            "sudo bash -n scripts/build.sh",
            "bash -n scripts/build.sh; bash scripts/build.sh",
            "bash -n \"$(cat .env)\"",
            "fish -n scripts/build.sh",
        ] {
            let result = classify(&root, harness, command);
            assert_ne!(result.minimum_action, "allow", "{harness}: {command}");
        }
    }
    std::fs::remove_dir_all(root).unwrap();
}
