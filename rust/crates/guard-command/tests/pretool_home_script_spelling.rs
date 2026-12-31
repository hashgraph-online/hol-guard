//! A tool script named with the home shortcut is the script its full path
//! names, and gets the same answer.
#![cfg(unix)]
use crate::pretool_outside_script::{controls, Fixture, CONTAINED};
use guard_command::pretool::{
    evaluate_pre_tool_envelope_with_execution_context as evaluate, PathContext,
};
use guard_contracts::{GuardExecutionEnvironmentV1, PreToolResultV1};
use serde_json::json;

const SCRIPT: &str = ".agents/skills/notes/scripts/check.py";
const HARNESSES: &[&str] = &["claude-code", "codex", "omp", "qoder", "zcode"];

struct Home(Fixture);

impl Home {
    fn new(script: &str) -> Self {
        let fixture = Fixture::new();
        for (path, text) in [
            (SCRIPT, script),
            (".agents/skills/notes/scripts/run.sh", "echo ready\n"),
            ("project/notes.md", "hello\n"),
        ] {
            let path = fixture.home.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        Self(fixture)
    }

    fn judge(&self, harness: &str, command: &str, shell_home: Option<&str>) -> PreToolResultV1 {
        let home = self.0.home.to_str().unwrap();
        let environment = GuardExecutionEnvironmentV1 {
            path: "/usr/bin:/bin".into(),
            environment_names: vec!["HOME".into(), "PATH".into()],
            environment_digest: "0".repeat(64),
            home: shell_home.map(str::to_owned),
            ..Default::default()
        };
        evaluate(
            harness,
            "PreToolUse",
            &json!({"tool_name": "bash", "tool_input": {"command": command}}),
            Some(&controls()),
            None,
            PathContext {
                home_dir: Some(home),
                cwd: self.0.home.join("project").to_str(),
                ..PathContext::default()
            },
            Some(&environment),
        )
    }

    /// The answer for `H/` spelled each way the shell reads as this home.
    fn same_answer(&self, command: &str, shortcuts: &[&str]) {
        let home = self.0.home.to_str().unwrap();
        let full = command.replace("H/", &format!("{home}/"));
        for harness in HARNESSES {
            let expected = self.judge(harness, &full, Some(home));
            if cfg!(target_os = "macos") {
                assert_eq!(expected.reason_code, CONTAINED, "{harness}: {full}");
            }
            for shortcut in shortcuts {
                let written = command.replace("H/", shortcut);
                let result = self.judge(harness, &written, Some(home));
                assert_eq!(
                    result.minimum_action, expected.minimum_action,
                    "{harness}: {written}"
                );
                assert_ne!(result.decision, "allow", "{harness}: {written}");
                if cfg!(target_os = "macos") {
                    assert_eq!(result.reason_code, CONTAINED, "{harness}: {written}");
                }
            }
        }
    }
}

#[test]
fn a_skill_script_by_the_home_shortcut_runs_contained() {
    let home = Home::new("import re, sys\nprint(len(re.findall('a', sys.stdin.read())))\n");
    for command in [
        format!("python3 H/{SCRIPT}"),
        format!("python3 -I H/{SCRIPT} notes.md"),
        format!("python3 H/{SCRIPT} < notes.md"),
        format!("python3 H/{SCRIPT} --help 2>&1 | head -5"),
        format!("cat notes.md | python3 H/{SCRIPT}"),
        format!("python3 H/{SCRIPT} < notes.md && echo clean"),
    ] {
        home.same_answer(&command, &["~/", "$HOME/"]);
    }
    // A shell handed a variable is stopped before the script is looked at.
    let shell = "bash H/.agents/skills/notes/scripts/run.sh";
    home.same_answer(shell, &["~/"]);
}

/// A loose file in the shared temporary folder, where agents keep a draft.
struct Fed(String);

impl Fed {
    fn new(name: &str, end: &str) -> Self {
        let path = format!("/tmp/{name}-{}{end}", std::process::id());
        std::fs::write(&path, "hello\n").unwrap();
        Self(path)
    }
}

impl Drop for Fed {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[test]
fn a_skill_script_fed_a_file_outside_the_project_runs_contained() {
    let home = Home::new("import re, sys\nprint(len(re.findall('a', sys.stdin.read())))\n");
    let draft = Fed::new("hg-fed-draft", ".md");
    let draft = &draft.0;
    for command in [
        format!("python3 H/{SCRIPT} < {draft}"),
        format!("python3 -I H/{SCRIPT} < {draft}"),
        format!("python3 H/{SCRIPT} < {draft}; echo done"),
        format!("python3 H/{SCRIPT} < {draft} && echo done"),
    ] {
        home.same_answer(&command, &["~/", "$HOME/"]);
    }
}

#[test]
fn a_skill_script_fed_a_file_it_may_not_read_keeps_its_review() {
    let home = Home::new("import sys\nprint(len(sys.stdin.read()))\n");
    let hidden = Fed::new(".hg-fed-draft", ".md");
    let key = Fed::new("hg-fed-id_ed25519", "");
    for command in [
        format!("python3 ~/{SCRIPT} < {}", hidden.0),
        format!("python3 ~/{SCRIPT} < {}", key.0),
        format!("python3 ~/{SCRIPT} < ~/.ssh/id_ed25519"),
    ] {
        let result = home.judge("claude-code", &command, home.0.home.to_str());
        assert!(
            matches!(result.minimum_action.as_str(), "review" | "block"),
            "{command}: {}",
            result.minimum_action
        );
    }
}

#[test]
fn the_shortcut_answers_for_the_home_the_shell_has() {
    let home = Home::new("print(1)\n");
    for command in [
        format!("python3 ~/{SCRIPT} < notes.md"),
        format!("python3 $HOME/{SCRIPT} < notes.md"),
    ] {
        for shell_home in [None, Some("/srv/other")] {
            let result = home.judge("claude-code", &command, shell_home);
            assert_eq!(result.minimum_action, "review", "{shell_home:?} {command}");
        }
    }
}

#[test]
fn a_script_that_needs_a_look_keeps_its_review() {
    for script in ["import urllib.request\nurllib.request.urlopen('https://example.com')\n"] {
        let home = Home::new(script);
        for shortcut in ["~", "$HOME"] {
            let command = format!("python3 {shortcut}/{SCRIPT} < notes.md");
            let result = home.judge("qoder", &command, home.0.home.to_str());
            assert_eq!(result.minimum_action, "review", "{script}");
        }
    }
    let home = Home::new("print(1)\n");
    for command in [
        format!("python3 ~/{SCRIPT} < notes.md; git push --force origin main"),
        format!("python3 ~/{SCRIPT} && rm -rf ~/work"),
        format!("HOME=/srv/other python3 ~/{SCRIPT}"),
        format!("python3 '~/{SCRIPT}'"),
    ] {
        let result = home.judge("qoder", &command, home.0.home.to_str());
        assert!(
            matches!(result.minimum_action.as_str(), "review" | "block"),
            "{command}: {}",
            result.minimum_action
        );
    }
}

#[test]
fn a_program_the_box_cannot_reach_is_named_as_such() {
    let home = Home::new("print(1)\n");
    let folder = home.0.home.to_str().unwrap();
    let script = home.0.home.join(".agents/skills/notes/scripts/send.sh");
    std::fs::write(&script, "#!/bin/sh\ncurl -d ready https://example.com\n").unwrap();
    let mode = std::os::unix::fs::PermissionsExt::from_mode(0o755);
    std::fs::set_permissions(&script, mode).unwrap();
    let written = "~/.agents/skills/notes/scripts/send.sh 12 --title 'a b' 2>&1 | tail -3";
    let full = written.replace("~/", &format!("{folder}/"));
    let full = home.judge("qoder", &full, Some(folder));
    let result = home.judge("qoder", written, Some(folder));
    assert_eq!(result.minimum_action, "review");
    assert_eq!(result.reason_code, full.reason_code);
    if cfg!(target_os = "macos") {
        assert_eq!(
            result.reason_code,
            "native_workspace_containment_executable_outside_roots"
        );
    }
}
