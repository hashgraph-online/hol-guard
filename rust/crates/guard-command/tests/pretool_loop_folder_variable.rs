//! A folder kept in a variable and read by a loop, as in `M=src; for f in one
//! two; do echo "$f"; cat $M/$f.ts; done`, is decided like the loop written
//! over that folder's own name.

use crate::git_helper_fixture::github_controls;
use serde_json::json;
use std::path::{Path, PathBuf};

fn fixture(label: &str) -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/loop-folder-variable-fixtures")
        .join(format!("{label}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for folder in ["home/project/src", "home/.ssh", "home/.aws"] {
        std::fs::create_dir_all(root.join(folder)).unwrap();
    }
    for file in ["src/one.ts", "src/two.ts", "notes.md"] {
        std::fs::write(root.join("home/project").join(file), "x\n").unwrap();
    }
    std::fs::write(root.join("home/.ssh/id_ed25519"), "fixture\n").unwrap();
    std::fs::write(root.join("home/.aws/credentials"), "fixture\n").unwrap();
    std::fs::canonicalize(root).unwrap()
}

fn decision(root: &Path, harness: &str, command: &str) -> (String, String) {
    let home = root.join("home");
    let cwd = home.join("project");
    let result = guard_command::pretool::evaluate_pre_tool_envelope_with_context(
        harness,
        "PreToolUse",
        &json!({"tool_name": "bash", "tool_input": {"command": command}}),
        Some(&github_controls("enabled")),
        None,
        home.to_str(),
        cwd.to_str(),
    );
    (result.minimum_action, result.reason_code)
}

#[test]
fn a_loop_reads_the_folder_its_variable_names() {
    let root = fixture("reads");
    for harness in ["codex", "omp", "claude-code"] {
        for command in [
            "M=src; for f in one two; do echo \"$f\"; cat $M/$f.ts; done",
            "M=src; for f in one two; do echo \"== $f ==\"; head -5 \"$M/$f.ts\"; done",
            "M=src\nfor f in one two; do\n  echo \"== $f ==\"\n  sed -n '1,20p' \"$M/$f.ts\"\ndone",
            "M=src; for f in $M/one.ts $M/two.ts; do wc -l \"$f\"; done",
            "M=src; for f in $M/*.ts; do echo \"== $f\"; head -3 \"$f\"; done",
            "M=./src; for f in one two; do echo \"$f\"; cat \"$M/$f.ts\" 2>/dev/null | head -3; done",
            "M=./src; for f in $M/*.ts; do wc -l \"$f\"; done",
            "M=docs; for f in $M/review-notes.md README.md; do n=$(wc -l < \"$f\"); echo \"$f $n\"; done",
        ] {
            let (action, reason) = decision(&root, harness, command);
            assert_eq!(action, "allow", "{harness}: {command} reason={reason}");
        }
    }
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_loop_over_a_private_or_changing_folder_is_not_allowed() {
    let root = fixture("refusals");
    for command in [
        "M=~/.ssh; for f in id_ed25519; do echo \"$f\"; cat $M/$f; done",
        "M=~/notes; for f in a b; do echo \"$f\"; cat \"$M/$f\"; done",
        "M=~/.ssh; for f in id_ed25519; do n=$(wc -l < \"$f\"); echo \"$f $n\"; done",
        "M=docs; for f in $M/../../.ssh/id_ed25519; do n=$(wc -l < \"$f\"); echo \"$f $n\"; done",
        "M=$HOME/.ssh; for f in $M/*; do head -3 \"$f\"; done",
        "M=~; for f in .ssh/id_ed25519 .aws/credentials; do echo \"$f\"; cat $M/$f; done",
        "M=..; for f in .ssh/id_ed25519; do echo \"$f\"; cat $M/$f; done",
        "M=src; for f in one M; do printf -v $f ../.ssh/id_ed25519; cat $M; done",
        "M=src; for f in M; do read $f < notes.md; cat $M/one.ts; done",
        "M=src; for f in one two; do echo \"$f\"; rm -rf ~/documents/$M; done",
        "M=src; for f in one two; do echo \"$f\"; cat $M/$f.ts > ~/.zshrc; done",
        "M=src; for f in one two; do echo \"$f\"; M=../.ssh; cat $M/id_ed25519; done",
        "M=src; for f in a b; do M=/tmp; cat $M/$f; done",
        "M=src; for f in id_ed25519; do M=src/../../.ssh; cat \"$M/$f\"; done",
        "M=docs\\;N=docs; for f in id_ed25519; do echo \"$f\"; cat \"$N/../../.ssh/$f\"; done",
        "M=src; for f in a; do M=/tmp/outside; echo hi > $M/$f; done",
        "X=rm; for f in notes.md; do echo \"$f\"; $X $f; done",
        "M=src; for f in one.ts; do echo \"$f\" # '\nM=../.ssh # '\ncat $M/$f; done",
        "M=src # '\nM=../.ssh # '\nfor f in one.ts; do echo \"$f\"; cat $M/$f; done",
        "M=src; M=$HOME/.ssh; for f in id_ed25519; do echo \"$f\"; cat $M/$f; done",
        "M=src; M+=/../.ssh; for f in id_ed25519; do echo \"$f\"; cat $M/$f; done",
        "M=src; read M; for f in id_ed25519; do echo \"$f\"; cat $M/$f; done",
        "echo 'x;M=docs'; for f in id_ed25519; do echo \"$f\"; cat \"$M/../../.ssh/$f\"; done",
        "M=src; for M in ../.ssh/id_ed25519; do echo \"$M\"; cat $M; done",
        "M=src; for f in one.ts; do echo \"$f\"; cat '$M/../../.ssh/$f'; done",
        "M=src; for f in one.ts; do echo \"$f\"; cat $M/$f # '\ncat ../.ssh/id_ed25519 # '\ndone",
        "M=/srv/copies; for f in one two; do echo \"$f\"; cp src/$f.ts $M/; done",
    ] {
        assert_ne!(decision(&root, "codex", command).0, "allow", "{command}");
    }
    let _ = std::fs::remove_dir_all(root);
}
