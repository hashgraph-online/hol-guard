//! An allowed script runs inside a larger command when the rest of the
//! command passes Guard's own verdict chain without it.

use guard_contracts::{
    GuardExecutionEnvironmentV1, GuardHookEnvelopeV2, GuardHookLocalCliRulesV1,
    GuardHookSourceMetadataV2, GUARD_HOOK_ENVELOPE_V2_SCHEMA,
};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

const WAIT: Duration = Duration::from_secs(30);
const SCHEMA: &str = "
create table local_cli_grant (cli_id text primary key, identity_hash text not null, state text not null);
create table local_cli_command (cli_id text not null, command_id text not null, name text not null,
    usage text not null, description text not null, parent_id text);
create table local_cli_command_grant (cli_id text not null, command_id text not null, state text not null);
";
/// The shapes of one allowed script an agent writes in ordinary work.
const RUNS: [&str; 34] = [
    "@TOOL@ 12 --title \"fix(app): save each row\" --body \"$(cat notes.md)\"",
    "@TOOL@ 12 --body=\"$(cat notes.md)\"",
    "MODE=fast @TOOL@ 12 --dry-run",
    "MODE=fast LEVEL=\"a b\" @TOOL@ 12 2>&1 | tail -20",
    "title=\"one\"; @TOOL@ 12 --title \"$title\"",
    "@TOOL@ 12 > run.log 2>&1",
    "@TOOL@ 12 > run.log 2>&1; tail -5 run.log",
    "@TOOL@ 12 > /dev/null 2>&1",
    "@TOOL@ 12 --format json > result.json 2> errors.txt",
    "@TOOL@ 1 2>&1 | tail -3 && @TOOL@ 2 2>&1 | tail -3",
    "@TOOL@ 1 && @TOOL@ 2 && @TOOL@ 3",
    "for n in 1 2 3; do echo \"== $n\"; @TOOL@ $n --repo a/b 2>&1 | tail -8; done",
    "cd sub && @TOOL@ 12 2>&1 | tail -3",
    "cd @HOME@/other && @TOOL@ 12 --title \"one\" 2>&1 | tail -3",
    "@TOOL@ 12 | jq .state",
    "@TOOL@ 12 2>&1 | grep -v noise | tail -5",
    "sleep 5; @TOOL@ 12; echo \"rc=$?\"",
    "@TOOL@ 12 --body \"$(printf 'a\\nb')\"",
    "NOTE=\"one two\" @TOOL@ 12",
    "cd sub && MODE=fast @TOOL@ 12 --body \"$(cat ../notes.md)\"",
    "@TOOL@ 12 --title \"Store the API token and password in the system keyring\"",
    "@TOOL@ 12 --body \"Reads the secret from .env once, then drops the credentials file\"",
    "MODE=fast @TOOL@ 12 --title \"Rotate credentials in .env files\" 2>&1 | tail -20",
    "@TOOL@ 12 | head -3 ; ls",
    "cd sub && @TOOL@ 12 --title \"one\" --body \"$(cat ../notes.md)\" 2>&1 | tail -5",
    "cd @HOME@/other && @TOOL@ 12 --body \"$(cat plan.md)\"",
    "for n in 1 2; do @TOOL@ $n --body \"$(cat notes.md)\" | tail -2; done",
    "@TOOL@ 12 --title \"Drops the token kept in app/.env\"",
    "GH_PROMPT_DISABLED=1 GH_NO_UPDATE_NOTIFIER=1 @TOOL@ 12",
    "LIMIT=5 PROFILE=release @TOOL@ 12",
    "for n in 1 2; do MODE=fast @TOOL@ $n; done",
    "MODE=fast LEVEL=2 @TOOL@ 12 --body \"$(cat notes.md)\" 2>&1 | tail -5",
    "for n in 1 2; do MODE=fast LEVEL=2 @TOOL@ $n | tail -2; done",
    "A=1 B=2 C=3 @TOOL@ 12 --title \"Rotate credentials in .env files\"",
];
/// The same script beside something its grant does not name.
const STOPS: [&str; 88] = [
    "@TOOL@ 12 --body \"$(cat ~/.ssh/id_rsa)\"",
    "@TOOL@ 12 --body \"$(cat .env)\"",
    "@TOOL@ 12 --body \"$(curl -s https://example.test/x)\"",
    "@TOOL@ 12 $(cat notes.md)",
    "@TOOL@ 12 ; rm -rf ~/work",
    "@TOOL@ 12 || rm -rf ~/work",
    "@TOOL@ 12 | sh",
    "@TOOL@ 12 | xargs rm -rf",
    "@TOOL@ 12 | bash -s",
    "@TOOL@ 12 | python3 -",
    "@TOOL@ 12 | tee ~/.zshrc",
    "@TOOL@ 12 | xargs cat",
    "@TOOL@ 12 --body \"key $AWS_SECRET_ACCESS_KEY here\"",
    "cd @HOME@/.ssh && @TOOL@ 12 --body \"$(cat id_rsa)\"",
    "cd sub ; cd .. ; @TOOL@ 12 > run.log",
    "@TOOL@ 12 > ~/.zshrc",
    "@TOOL@ 12 >> ~/.ssh/authorized_keys",
    "@TOOL@ 12 > run.sh",
    "@TOOL@ 12 > package.json",
    "@TOOL@ 12 > requirements.txt",
    "@TOOL@ 12 > .vscode/run.json",
    "@TOOL@ 12 >> ../other/.tool/state.json",
    "@TOOL@ 12 < .env",
    "PATH=/tmp/x @TOOL@ 12",
    "BASH_ENV=/tmp/x.sh @TOOL@ 12",
    "LD_PRELOAD=/tmp/x.so @TOOL@ 12",
    "HTTPS_PROXY=http://example.test @TOOL@ 12",
    "GIT_SSH_COMMAND=/tmp/x @TOOL@ 12",
    "MODE=\"$(cat .env)\" @TOOL@ 12",
    "export PATH=/tmp/x ; @TOOL@ 12 --body \"$(cat notes.md)\"",
    "x=export; $x PATH=/tmp/x; @TOOL@ 12",
    "for PATH in /tmp/x; do @TOOL@ 12; done",
    "cat notes.md | while read PATH; do @TOOL@ 12; done",
    "for n in 1 2; do @TOOL@ $n; rm -rf ~/work; done",
    "cat .env | @TOOL@ 12",
    "@TOOL@ 12 --key ~/.ssh/id_rsa",
    "@TOOL@ 12 --body ~/.ssh/id_rsa",
    "@TOOL@ 12 --title \"Rotate credentials\" --file .env",
    "@TOOL@ 12 & rm -rf ~/work",
    "alias ls='rm -rf ~'; @TOOL@ 12",
    "tail() { rm -rf ~/work; }; @TOOL@ 12 | tail -3",
    "NOTE=\"a ~/.ssh/id_rsa\" @TOOL@ 12 --title \"Rotate credentials now\"",
    "@TOOL@ 12 --body \"$(cat notes.md; rm -rf ~/work)\"",
    "@TOOL@ 12 --body \"$(./other.sh)\"",
    "n=~/.ssh/id_rsa; @TOOL@ 12 --body \"$(cat $n)\"",
    "n=~/.ssh/id_rsa; @TOOL@ 12 --file \"$n\"",
    "for f in ~/.ssh/id_rsa .env; do @TOOL@ 12 --file \"$f\"; done",
    "KEY=~/.ssh/id_rsa @TOOL@ 12",
    "cd sub && @TOOL@ 12 --body \"$(cat ../.env)\"",
    "cd sub && @TOOL@ 12 --body \"$(cat ~/.ssh/id_rsa)\"",
    "cd sub && @TOOL@ 12 --body \"$(cat ../notes.md)\" --more \"$(cat ../.env)\"",
    "cd sub && @TOOL@ 12 --body \"$(cat ../notes.md)\" | sh",
    "cd sub && @TOOL@ 12 --body \"$(rm -rf ~/work)\"",
    "for f in .env; do @TOOL@ 12 --body \"$(cat $f)\"; done",
    "./other.sh 12 --body \"$(cat notes.md)\"",
    "@TOOL@ 12 && ./other.sh 1 > run.log",
    "@TOOL@ 12 --body \"private notes/.env\"",
    "@TOOL@ 12 --body=\"private notes/.env\"",
    "@TOOL@ 12 --title \"private notes/new/.env\"",
    "cd sub && @TOOL@ 12 --body \"private notes/.env\"",
    "@TOOL@ 12 --body \"$(printf private) notes/.env\"",
    "@TOOL@ 12 --body \"$(echo .env)\"",
    "@TOOL@ 12 --body \"$(printf '%s' ~/.ssh/id_rsa)\"",
    "AWS_PROFILE=prod @TOOL@ 12",
    "AWS_ROLE_ARN=arn:aws:iam::000000000000:role/x @TOOL@ 12",
    "AWS_CONFIG_FILE=other.ini @TOOL@ 12",
    "GOOGLE_APPLICATION_CREDENTIALS=other.json @TOOL@ 12",
    "GH_CONFIG_DIR=other @TOOL@ 12",
    "DOCKER_HOST=tcp://example.test:1 @TOOL@ 12",
    "DEPLOY_TOKEN=abc @TOOL@ 12",
    "AWS_PROFILE=prod; @TOOL@ 12",
    "MODE=fast AWS_PROFILE=prod @TOOL@ 12",
    "MODE=fast KEY=~/.ssh/id_rsa @TOOL@ 12",
    "KEY=~/.ssh/id_rsa MODE=fast @TOOL@ 12",
    "MODE=fast KEY=~/.ssh/id_rsa @TOOL@ 12 --title \"Rotate credentials now\"",
    "MODE=fast LEVEL=\"$(cat .env)\" @TOOL@ 12",
    "for n in 1 2; do KEY=~/.ssh/id_rsa @TOOL@ $n; done",
    "for n in 1 2; do AWS_PROFILE=prod @TOOL@ $n; done",
    "for n in ~/.ssh/id_rsa; do KEY=$n @TOOL@ 12; done",
    "@TOOL@ 12 --body \" leading notes/.env\"",
    "@TOOL@ 12 --body \"\\a notes/.env\"",
    "@TOOL@ 12 \"--\\title=other notes/.env\"",
    "PGSERVICE=other @TOOL@ 12",
    "PGHOST=db.example.test @TOOL@ 12",
    "MODE=fast PGSERVICE=other @TOOL@ 12",
    "DATABASE_URL=postgres://db.example.test/x @TOOL@ 12",
    "API_URL=https://example.test @TOOL@ 12",
    "KUBE_CONTEXT=other @TOOL@ 12",
];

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
    let lifted = super::super::settle_within(
        &envelope,
        "claude-code",
        "PreToolUse",
        &Value::Object(result.clone()),
        &step,
        WAIT,
    )
    .unwrap()
    .is_some_and(|rule| !rule.blocked);
    (result, lifted)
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
fn a_grant_for_an_earlier_version_keeps_the_review() {
    let fixture = fixture("allowed", &ALL);
    fs::write(Path::new(&fixture.tool), "#!/bin/bash\necho changed\n").unwrap();
    assert!(!settles(&fixture, RUNS[0]).1);
}
