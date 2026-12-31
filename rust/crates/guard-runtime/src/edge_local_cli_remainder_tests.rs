//! An allowed script runs inside a larger command when the rest of the
//! command passes Guard's own verdict chain without it.

use guard_contracts::{
    GuardExecutionEnvironmentV1, GuardHookEnvelopeV2, GuardHookLocalCliRuleV1,
    GuardHookLocalCliRulesV1, GuardHookSourceMetadataV2, GUARD_HOOK_ENVELOPE_V2_SCHEMA,
};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

#[path = "edge_local_cli_remainder_cases.rs"]
mod cases;
use cases::{RUNS, STOPS};

const WAIT: Duration = Duration::from_secs(30);
const SCHEMA: &str = "
create table local_cli_grant (cli_id text primary key, identity_hash text not null, state text not null);
create table local_cli_command (cli_id text not null, command_id text not null, name text not null,
    usage text not null, description text not null, parent_id text);
create table local_cli_command_grant (cli_id text not null, command_id text not null, state text not null);
";

struct Fixture {
    envelope: GuardHookEnvelopeV2,
    tool: String,
    _root: tempfile::TempDir,
}

fn identity(
    script: &str,
    cwd: &str,
    home: &str,
    env: &BTreeMap<String, String>,
) -> guard_contracts::UnlistedCliV1 {
    crate::local_cli_identify::identify(&crate::local_cli_identify::Request {
        command_text: script,
        cwd,
        home_dir: Some(home),
        user_home: home,
        compound: false,
        env,
        budget_ms: 2_000,
    })
    .unwrap()
    .into_iter()
    .next()
    .unwrap()
}

/// A home with a project in it and `tool.sh` outside that project, allowed
/// with the command states in `commands`.
fn fixture(state: &str, commands: &[(&str, &str)]) -> Fixture {
    let root = tempfile::Builder::new()
        .prefix("remainder")
        .tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target"))
        .unwrap();
    let home = fs::canonicalize(root.path()).unwrap();
    let workspace = home.join("project");
    let guard_home = home.join(".guard");
    let tools = home.join("tools");
    for directory in [&workspace.join("sub"), &guard_home, &tools] {
        fs::create_dir_all(directory).unwrap();
    }
    fs::write(workspace.join("notes.md"), "Saves each row.\n").unwrap();
    fs::create_dir_all(home.join("other")).unwrap();
    fs::write(home.join("other/plan.md"), "Saves each row.\n").unwrap();
    for directory in ["private notes", " leading notes", "\\a notes"] {
        fs::create_dir_all(workspace.join(directory)).unwrap();
        fs::write(workspace.join(directory).join(".env"), "MODE=synthetic\n").unwrap();
    }
    for script in [tools.join("tool.sh"), workspace.join("other.sh")] {
        fs::write(&script, "#!/bin/bash\necho \"$@\"\n").unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    }
    fs::create_dir_all(home.join(".ssh")).unwrap();
    fs::write(home.join(".ssh/id_rsa"), "synthetic\n").unwrap();
    fs::write(workspace.join(".env"), "MODE=synthetic\n").unwrap();
    for project in [workspace.clone(), home.join("other")] {
        for directory in ["objects", "refs/heads"] {
            fs::create_dir_all(project.join(".git").join(directory)).unwrap();
        }
        fs::write(project.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(
            project.join(".git/config"),
            "[core]\n\trepositoryformatversion = 0\n\tbare = false\n",
        )
        .unwrap();
    }
    let tool = tools.join("tool.sh").to_str().unwrap().to_owned();
    let home = home.to_str().unwrap().to_owned();
    let workspace = workspace.to_str().unwrap().to_owned();
    let env = [("PATH".to_owned(), "/usr/bin:/bin".to_owned())]
        .into_iter()
        .collect();
    let identity = identity(&tool, &workspace, &home, &env);
    let store_path = guard_home.join("guard.db");
    let connection = rusqlite::Connection::open(&store_path).unwrap();
    connection.execute_batch(SCHEMA).unwrap();
    connection
        .execute(
            "insert into local_cli_grant values (?1, ?2, ?3)",
            [
                identity.cli_id.as_str(),
                identity.identity_hash.as_str(),
                state,
            ],
        )
        .unwrap();
    for (command, state) in commands {
        connection
            .execute(
                "insert into local_cli_command values (?1, ?2, ?2, '', '', null)",
                [identity.cli_id.as_str(), command],
            )
            .unwrap();
        connection
            .execute(
                "insert into local_cli_command_grant values (?1, ?2, ?3)",
                [identity.cli_id.as_str(), command, state],
            )
            .unwrap();
    }
    Fixture {
        envelope: GuardHookEnvelopeV2 {
            schema: GUARD_HOOK_ENVELOPE_V2_SCHEMA.to_owned(),
            request_id: Some("edge-remainder".to_owned()),
            harness: "claude-code".to_owned(),
            event: "PreToolUse".to_owned(),
            raw_payload: Value::Null,
            deadline_budget_ms: Some(20_000),
            policy_generation: 1,
            policy_snapshot: Value::Null,
            source: GuardHookSourceMetadataV2 {
                cwd: Some(workspace),
                home_dir: home.clone(),
                guard_home: guard_home.to_str().unwrap().to_owned(),
                source_ref_external_allowed: false,
                execution_environment: Some(GuardExecutionEnvironmentV1 {
                    path: "/usr/bin:/bin".to_owned(),
                    environment_digest: "0".repeat(64),
                    home: Some(home.clone()),
                    ..GuardExecutionEnvironmentV1::unavailable()
                }),
            },
            recording_only: false,
            local_cli_rules: Some(GuardHookLocalCliRulesV1 {
                store_path: store_path.to_str().unwrap().to_owned(),
                user_home: home,
                env,
                exact_action_control_digest: None,
                review_payload_facts: false,
            }),
            observe_local_cli: false,
            record_receipt: false,
            record_activity: false,
            post_tool_evidence_ack: false,
            record_pre_tool_activity: false,
            structured_output_config: None,
            containment_sink: None,
        },
        tool,
        _root: root,
    }
}

const ALL: [(&str, &str); 6] = [
    ("root", "allow"),
    ("other", "allow"),
    ("--title", "allow"),
    ("--body", "allow"),
    ("--repo", "allow"),
    ("--dry-run", "allow"),
];

/// Guard's own verdict for `command`, and whether the grant lifts it. A
/// verdict of `allow` already runs.
fn settles(fixture: &Fixture, command: &str) -> (Map<String, Value>, bool) {
    let (result, rule) = settled(fixture, command);
    (result, rule.is_some_and(|rule| !rule.blocked))
}

/// Guard's own verdict for `command` and what the grant makes of it.
fn settled(
    fixture: &Fixture,
    command: &str,
) -> (Map<String, Value>, Option<GuardHookLocalCliRuleV1>) {
    let mut envelope = fixture.envelope.clone();
    let command = command
        .replace("@TOOL@", &fixture.tool)
        .replace("@HOME@", &fixture.envelope.source.home_dir);
    envelope.raw_payload = json!({
        "tool_name": "Bash",
        "tool_input": { "command": command },
        "cwd": fixture.envelope.source.cwd,
    });
    let step = |payload: &Value, budget: u64| {
        crate::edge::pre_tool_chain::step(
            &envelope,
            "claude-code",
            "PreToolUse",
            None,
            payload,
            budget,
        )
    };
    let result = step(&envelope.raw_payload, 20_000).unwrap();
    let rule = super::super::settle_within(
        &envelope,
        "claude-code",
        "PreToolUse",
        &Value::Object(result.clone()),
        &step,
        WAIT,
    )
    .unwrap();
    (result, rule)
}

fn why(result: &Map<String, Value>) -> String {
    format!("{} {}", result["minimum_action"], result["reason_code"])
}

#[test]
fn an_allowed_script_runs_in_every_shape_whose_rest_passes() {
    let fixture = fixture("allowed", &ALL);
    let held: Vec<String> = RUNS
        .iter()
        .filter_map(|command| {
            let (result, lifted) = settles(&fixture, command);
            (result["minimum_action"] != "allow" && !lifted)
                .then(|| format!("{command}: {}", why(&result)))
        })
        .collect();
    assert!(held.is_empty(), "still held:\n{}", held.join("\n"));
}

#[test]
fn what_the_grant_does_not_name_keeps_its_stop() {
    let fixture = fixture("allowed", &ALL);
    let ran: Vec<String> = STOPS
        .iter()
        .filter_map(|command| {
            let (result, lifted) = settles(&fixture, command);
            (result["minimum_action"] == "allow" || lifted)
                .then(|| format!("{command}: {}", why(&result)))
        })
        .collect();
    assert!(ran.is_empty(), "ran without a review:\n{}", ran.join("\n"));
}

#[test]
fn a_script_the_user_did_not_allow_keeps_every_stop() {
    for state in ["blocked", "unset"] {
        let fixture = fixture(state, &ALL);
        for command in RUNS {
            assert!(!settles(&fixture, command).1, "{state}: {command}");
        }
    }
}

#[test]
fn a_value_only_the_shell_knows_needs_every_command_allowed() {
    let mut commands = ALL.to_vec();
    commands.push(("--force", "block"));
    let fixture = fixture("allowed", &commands);
    assert!(!settles(&fixture, "@TOOL@ 12 --body \"$(cat notes.md)\"").1);
    assert!(settles(&fixture, "MODE=fast @TOOL@ 12 --body one").1);
    assert!(!settles(&fixture, "MODE=fast @TOOL@ 12 --force").1);
    // A pattern can match a file named like an option.
    for word in ["*", "--f?rce", "--[f]orce", "{--force,one}"] {
        assert!(
            !settles(&fixture, &format!("MODE=fast @TOOL@ 12 {word}")).1,
            "{word}"
        );
    }
    for word in ["'*'", "\"f?rce\"", "\\*"] {
        let command = format!("MODE=fast @TOOL@ 12 --title {word}");
        assert!(settles(&fixture, &command).1, "{word}");
    }
}

/// Whether the grant lifts `command` when every other command in it passes
/// on the one silent warning of the shipped default.
fn lifts_beside_warnings(fixture: &Fixture, command: &str) -> bool {
    let mut envelope = fixture.envelope.clone();
    let review = |code: &str| {
        json!({
            "decision": "deny",
            "minimum_action": "require-reapproval",
            "policy_action": "require-reapproval",
            "reason_code": code,
        })
    };
    envelope.raw_payload = json!({
        "tool_name": "Bash",
        "tool_input": { "command": command.replace("@TOOL@", &fixture.tool) },
        "cwd": fixture.envelope.source.cwd,
    });
    let step = |payload: &Value, _budget: u64| {
        let asked = payload.pointer("/tool_input/command")?.as_str()?;
        let verdict = if asked.contains(&fixture.tool) {
            review("native_command_review_required")
        } else {
            json!({
                "decision": "allow",
                "minimum_action": "warn",
                "policy_action": "warn",
                "reason_code": "native_policy_warning",
            })
        };
        verdict.as_object().cloned()
    };
    super::super::settle_within(
        &envelope,
        "claude-code",
        "PreToolUse",
        &review("native_command_review_required"),
        &step,
        WAIT,
    )
    .unwrap()
    .is_some_and(|rule| !rule.blocked)
}

#[test]
fn a_blocked_script_stops_the_line_it_would_pass_in_under_the_warn_default() {
    let commands = [
        "@TOOL@ 12 ; ./other.sh",
        "MODE=fast @TOOL@ 12 ; ./other.sh",
        "@TOOL@ 12 --body \"$(./other.sh)\"",
        "@TOOL@ 12 --body \"$(cat notes.md | ./other.sh)\"",
    ];
    let fixture = fixture("allowed", &ALL);
    for command in commands {
        assert!(lifts_beside_warnings(&fixture, command), "{command}");
    }
    let source = &fixture.envelope.source;
    let rules = fixture.envelope.local_cli_rules.as_ref().unwrap();
    let cwd = source.cwd.as_deref().unwrap();
    let other = identity("./other.sh", cwd, &source.home_dir, &rules.env);
    rusqlite::Connection::open(&rules.store_path)
        .unwrap()
        .execute(
            "insert into local_cli_grant values (?1, ?2, 'blocked')",
            [&other.cli_id, &other.identity_hash],
        )
        .unwrap();
    for command in commands {
        assert!(!lifts_beside_warnings(&fixture, command), "{command}");
    }
    assert!(lifts_beside_warnings(&fixture, "MODE=fast @TOOL@ 12 ; ls"));
}

#[test]
fn a_failed_change_cannot_reach_another_script_of_the_same_name() {
    let fixture = fixture("allowed", &ALL);
    let cwd = fixture.envelope.source.cwd.as_deref().unwrap();
    // The other script can appear after the check, so it need not be there.
    for present in [false, true] {
        if present {
            fs::write(Path::new(cwd).join("tool.sh"), "#!/bin/bash\n").unwrap();
        }
        for line in [
            "cd ~/tools; ./tool.sh 12",
            "cd ~/tools; \"./tool.sh\" 12",
            "cd ~/tools\n./tool.sh 12",
            "T=./tool.sh; cd ~/tools; $T 12",
            "cd ~/tools; bash ./tool.sh 12",
            "cd ~/tools; bash tool.sh 12",
            "cd ~/tools && echo ready; ./tool.sh 12",
            "X=$(false) && cd ~/tools && echo ready; ./tool.sh 12",
        ] {
            assert!(!settles(&fixture, line).1, "{present}: {line}");
        }
        assert!(settles(&fixture, "cd ~/tools && ./tool.sh 12 | tail -3").1);
        assert!(settles(&fixture, "cd ~/tools && ./tool.sh 12; echo done").1);
    }
}

#[test]
fn a_blocked_script_is_found_in_the_directory_its_substitution_runs_in() {
    let fixture = fixture("allowed", &ALL);
    let source = &fixture.envelope.source;
    let rules = fixture.envelope.local_cli_rules.as_ref().unwrap();
    let cwd = source.cwd.as_deref().unwrap();
    let other = identity("./other.sh", cwd, &source.home_dir, &rules.env);
    let below = Path::new(cwd).join("sub/other.sh");
    fs::write(&below, "#!/bin/bash\necho other\n").unwrap();
    fs::set_permissions(&below, fs::Permissions::from_mode(0o755)).unwrap();
    let after = "cd sub; @TOOL@ 12 --body \"$(./other.sh)\"";
    assert!(lifts_beside_warnings(&fixture, after));
    rusqlite::Connection::open(&rules.store_path)
        .unwrap()
        .execute(
            "insert into local_cli_grant values (?1, ?2, 'blocked')",
            [&other.cli_id, &other.identity_hash],
        )
        .unwrap();
    for command in ["X=\"$(./other.sh)\"; cd sub && @TOOL@ 12", after] {
        assert!(!lifts_beside_warnings(&fixture, command), "{command}");
    }
}

#[test]
fn a_bare_name_after_a_change_that_can_fail_needs_an_absolute_path_list() {
    let mut fixture = fixture("allowed", &ALL);
    let tools = Path::new(&fixture.tool).parent().unwrap().to_owned();
    let mut use_path = |path: String| {
        let source = &mut fixture.envelope.source;
        source.execution_environment.as_mut().unwrap().path = path.clone();
        let rules = fixture.envelope.local_cli_rules.as_mut().unwrap();
        rules.env.insert("PATH".to_owned(), path);
        ["cd ~/other; tool.sh 12", "cd ~/other && tool.sh 12"].map(|line| settles(&fixture, line).1)
    };
    let tools = tools.to_str().unwrap();
    assert_eq!(
        use_path(format!("{tools}:/usr/bin:/bin")),
        [true, true],
        "absolute entries"
    );
    for entry in ["", ".", "bin"] {
        let [after_failure, _] = use_path(format!("{tools}:/usr/bin:/bin:{entry}"));
        assert!(!after_failure, "{entry:?}");
    }
}

#[test]
fn a_git_command_after_an_allowed_script_is_not_recorded_as_a_git_review() {
    let fixture = fixture("allowed", &ALL);
    let (result, rule) = settled(&fixture, "@TOOL@ 12 && git log -3 --format=%h");
    assert_eq!(result["reason_code"], super::GIT_AFTER_PROGRAM);
    let answer = rule.unwrap().harness_response;
    assert_eq!(answer["reason_code"], "native_command_review_required");
}

#[test]
fn another_home_than_guards_keeps_the_review() {
    let mut fixture = fixture("allowed", &ALL);
    let command = "cd ~/other && @TOOL@ 12";
    assert!(settles(&fixture, command).1);
    let stamp = fixture.envelope.source.execution_environment.as_mut();
    stamp.unwrap().home = Some("/tmp/another-home".to_owned());
    assert!(!settles(&fixture, command).1);
}

#[test]
fn a_grant_for_an_earlier_version_keeps_the_review() {
    let fixture = fixture("allowed", &ALL);
    fs::write(Path::new(&fixture.tool), "#!/bin/bash\necho changed\n").unwrap();
    assert!(!settles(&fixture, RUNS[0]).1);
}
