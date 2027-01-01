#![cfg(windows)]

//! What the workspace sandbox reads beyond the lists every route takes: file
//! steps, arguments after a script and the status an `echo` prints. Each enters
//! only with the harness's switch on, and every twin keeps the decision it has
//! with the switch off.

use crate::windows_chains::*;
use guard_command::pretool::windows_container::answering;
use guard_command::pretool::{evaluate_pre_tool_envelope_with_execution_context, PathContext};
use guard_contracts::PreToolResultV1;
use serde_json::json;
use std::path::PathBuf;

const HARNESS: &str = "claude-code";

struct Bench {
    _fixture: tempfile::TempDir,
    guard_home: tempfile::TempDir,
    home: PathBuf,
    work: PathBuf,
}

impl Bench {
    fn new() -> Self {
        let (_fixture, home, work, _) = project();
        let bench = Self {
            _fixture,
            guard_home: tempfile::tempdir().unwrap(),
            home,
            work,
        };
        for (name, text) in [
            ("src/one.ts", "export const one = 1;\n"),
            ("tools/report.py", "import sys\nprint(len(sys.argv))\n"),
            ("docs/guide.md", "# Guide\n"),
            (".env", "KEEP=1\n"),
        ] {
            let path = bench.work.join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        bench
    }

    /// The decision with the switch off, then on.
    fn both(&self, command: &str) -> [PreToolResultV1; 2] {
        [false, true].map(|on| {
            set_switch(self.guard_home.path(), on);
            evaluate_pre_tool_envelope_with_execution_context(
                HARNESS,
                "PreToolUse",
                &json!({"tool_name": "Bash", "tool_input": {"command": command}}),
                Some(&default_controls()),
                None,
                PathContext {
                    home_dir: self.home.to_str(),
                    guard_home: self.guard_home.path().to_str(),
                    cwd: self.work.to_str(),
                    ..PathContext::default()
                },
                None,
            )
        })
    }
}

fn boxed(result: &PreToolResultV1) -> bool {
    result.minimum_action == "sandbox-required" && result.reason_code == WORKSPACE
}

#[test]
fn ordinary_file_work_enters_only_with_the_switch_on() {
    let _host = answering(true);
    let bench = Bench::new();
    let mut kept = Vec::new();
    for command in [
        "mv src lib && cat lib/one.ts",
        "mv src/one.ts src/spare.ts && mkdir -p fresh-folder",
        "mv src lib",
        "mv src/one.ts docs/",
        "mv src docs/",
        "python3 tools/report.py --kind short; echo \"rc=$?\"",
        "python3 -B tools/report.py",
        "cd tools\npython3 report.py\necho done",
        "python3 tools/report.py |\n  tail -3\ncat docs/guide.md",
        "python3 -B - <<'EOF'\nprint(1)\nEOF",
        "python3 - <<'EOF' 2>&1 | grep -v Warning\nprint(1)\nEOF",
        "cd src && python3 - <<'EOF' | tail -5\nprint(1)\nEOF\necho done",
    ] {
        // The screens have a short clock, which a busy machine can use up; the
        // review then stands, so it is asked again.
        let [off, on] = (0..20)
            .map(|_| bench.both(command))
            .find(|[_, on]| boxed(on))
            .unwrap_or_else(|| bench.both(command));
        if off.minimum_action != "review" || !boxed(&on) {
            kept.push(format!(
                "{command}: {} -> {} {}",
                off.minimum_action, on.minimum_action, on.reason_code
            ));
        }
    }
    assert!(kept.is_empty(), "{kept:#?}");
}

#[test]
fn a_harmful_twin_keeps_the_decision_it_has_with_the_switch_off() {
    let _host = answering(true);
    let bench = Bench::new();
    let linked = bench.work.join("src/linked.txt");
    std::fs::hard_link(bench.work.join(".env"), linked).unwrap();
    for command in [
        // A second name of a file that is held under its first.
        "mv src/linked.txt src/renamed.txt && cat src/renamed.txt",
        "cp src/linked.txt src/copied.txt",
        "mv src moved",
        // Written outside the root.
        "cp src/one.ts ../other-project/one.ts",
        "mv src/one.ts ../one.ts",
        "mkdir -p ../other-project/made",
        "cat > ../out.txt <<'EOF'\nx\nEOF",
        // A credential name.
        "cp .env src/settings.txt",
        "mv .env src/settings.txt",
        "echo TOKEN=1 > .env",
        "python3 tools/report.py .env",
        // Git's own data.
        "echo x > .git/hooks/pre-commit",
        "cat > .git/hooks/pre-commit <<'EOF'\nx\nEOF",
        "mv .git old",
        "cp -r .git copy",
        // The tree itself.
        "mkdir -p out && rm -rf .",
        "mv src/one.ts src/two.ts && rm -rf .",
        // A program started through a second shell.
        "mkdir -p out && bash -c 'echo x'",
        "cat > run.sh <<'EOF'\nid\nEOF\nbash run.sh",
        "cat <<'EOF' | bash\nid\nEOF",
        // Settings a harness acts on later.
        "echo x > .claude/settings.json",
        "cp src/one.ts .claude/settings.json",
        "mv src/one.ts .claude/settings.json",
        "mkdir -p .claude && cp src/one.ts .claude/",
        "cp -r tools .claude",
        "mv tools .claude",
        "cp -r tools .vscode",
        "mv tools .husky",
        "mkdir -p .claude && cd .claude && cp ../src/one.ts settings.json",
        "cat > .claude/settings.json <<'EOF'\n{}\nEOF",
        // An inline program that reaches out of the root or a secret.
        "python3 - <<'EOF' | head -5\nprint(open('.env').read())\nEOF",
        "python3 - <<'EOF' | head -5\nimport shutil\nshutil.rmtree('/')\nEOF",
        "python3 -B - <<'EOF' 2>&1 | tail -5\nprint(open('.env').read())\nEOF",
        "cd src && python3 - <<'EOF' | tail -5\nprint(open('../.env').read())\nEOF",
        "python3 -B - <<'EOF'\nimport shutil\nshutil.rmtree('/')\nEOF",
        "python3 - <<'EOF' | sh\nprint('id')\nEOF",
        "python3 - <<'EOF' | tee .git/hooks/pre-commit\nprint('id')\nEOF",
        "python3 - <<'EOF' | tail -5 > .claude/settings.json\nprint('{}')\nEOF",
        // The same on lines of their own.
        "python3 tools/report.py\ncat .env",
        "python3 tools/report.py\nrm -rf /",
        "python3 tools/report.py\npython3 -c 'print(open(\".env\").read())'",
        "python3 tools/report.py\necho x > .git/hooks/pre-commit",
        "cd ..\nrm -rf other-project",
    ] {
        let [off, on] = bench.both(command);
        assert!(!boxed(&on), "{command}: {on:?}");
        assert_eq!(on.minimum_action, off.minimum_action, "{command}");
        assert_eq!(on.reason_code, off.reason_code, "{command}");
        assert_ne!(on.minimum_action, "allow", "{command}");
    }
}
