//! Qoder sends Claude Code's tool names and inputs, with its own host fields
//! beside them: the folders the window opened in `workspace_dirs`, and for
//! `Skill` a `skill_context` record naming the skill it resolved.

use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static FIXTURE_COUNTER: AtomicU64 = AtomicU64::new(0);

const SEARCH_SCOPE: &str = "native_bounded_search_scope";
const TASK_METADATA: &str = "native_agent_task_metadata";

/// A home holding one checked-out project with ordinary source files.
fn fixture() -> (PathBuf, PathBuf) {
    let nonce = FIXTURE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target")
        .join(format!("guard-qoder-tools-{}-{nonce}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let home = root.join("home");
    let project = home.join("projects/storefront");
    write(&project.join(".git/HEAD"), "ref: refs/heads/main\n");
    write(&project.join("src/components/Navbar.tsx"), "export {};\n");
    write(
        &project.join("src/app/dashboard/overview/avatar.tsx"),
        "export {};\n",
    );
    write(&project.join("README.md"), "# Storefront\n");
    (
        std::fs::canonicalize(home).unwrap(),
        std::fs::canonicalize(project).unwrap(),
    )
}

fn write(path: &Path, contents: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, contents).unwrap();
}

fn qoder_payload(tool: &str, input: Value, project: &Path) -> Value {
    let cwd = project.to_string_lossy();
    json!({
        "hook_event_name": "PreToolUse",
        "tool_name": tool,
        "tool_input": input,
        "tool_use_id": "call-1",
        "session_id": "session-1",
        "cwd": cwd,
        "workspace_dirs": [cwd],
        "permission_mode": "default",
        "model": "auto",
        "transcript_path": "/transcripts/session-1.jsonl",
    })
}

fn evaluate(harness: &str, payload: &Value, home: &Path, project: &Path) -> (String, String) {
    let result = crate::pretool::evaluate_pre_tool_envelope_with_context(
        harness,
        "PreToolUse",
        payload,
        None,
        None,
        home.to_str(),
        project.to_str(),
    );
    (result.minimum_action, result.reason_code)
}

fn qoder(tool: &str, input: Value, home: &Path, project: &Path) -> (String, String) {
    evaluate("qoder", &qoder_payload(tool, input, project), home, project)
}

fn skill_context() -> Value {
    json!({
        "activation_source": "model",
        "plugin": {
            "displayName": "Review loop",
            "itemKind": "skill",
            "marketItemId": "item-1",
            "marketSourceId": "source-1",
            "orgId": "org-1",
            "version": "1.0.0",
        },
        "requested_skill_name": "review-loop",
        "skill_location": "/skills/review-loop/SKILL.md",
        "skill_name": "review-loop",
        "skill_source": "user",
        "skill_type": "prompt",
    })
}

#[test]
fn qoder_globs_inside_the_project_list_names_without_review() {
    let (home, project) = fixture();
    let folder = project.to_string_lossy().into_owned();
    for input in [
        json!({"pattern": "**/*Navbar*"}),
        json!({"pattern": "**/dashboard/**/*av*"}),
        json!({"pattern": "src/**/*.tsx", "path": folder}),
        json!({"pattern": "*.md", "path": "src"}),
    ] {
        let decision = qoder("Glob", input.clone(), &home, &project);
        assert_eq!(decision, ("allow".into(), SEARCH_SCOPE.into()), "{input}");
    }
    let decision = qoder(
        "Grep",
        json!({"pattern": "Navbar", "path": folder, "output_mode": "files_with_matches"}),
        &home,
        &project,
    );
    assert_eq!(decision, ("allow".into(), SEARCH_SCOPE.into()));
}

#[test]
fn qoder_searches_keep_review_where_claude_searches_do() {
    let (home, project) = fixture();
    // A home folder that holds a private key, as real ones do.
    write(&home.join(".ssh/id_ed25519"), "not a real key\n");
    for input in [
        json!({"pattern": "../**/*"}),
        json!({"pattern": "/etc/**"}),
        json!({"pattern": "~/**/*.pem"}),
        // A brace alternative is held to the proof each spelling gets alone.
        json!({"pattern": "{src,..}/**/*"}),
        json!({"pattern": "**/*", "path": home.to_string_lossy()}),
        json!({"pattern": "**/*", "limit": 10}),
    ] {
        let decision = qoder("Glob", input.clone(), &home, &project);
        assert_ne!(decision.0, "allow", "{input}");
    }
    // Qoder's own `Grep` fields widen or reshape the search; the proof does
    // not model them, so the search keeps its review.
    for input in [
        json!({"pattern": "Navbar", "include_pattern": "*.env"}),
        json!({"pattern": "Navbar", "exclude_pattern": "*.tsx"}),
        json!({"pattern": "Navbar", "names_only": true}),
    ] {
        let decision = qoder("Grep", input.clone(), &home, &project);
        assert_ne!(decision.0, "allow", "{input}");
    }
}

/// Claude Code, Qoder and Devin glob tools return names, never contents.
#[test]
fn a_glob_inside_the_project_lists_names_past_a_secret_file() {
    let (home, project) = fixture();
    // The project holds a `.env` and a key. A listing returns their names, as
    // `find .` and Oh My Pi's `glob` do, and reading either stays gated.
    write(&project.join(".env"), "MODE=prod\n");
    write(&project.join("deploy/id_ed25519"), "not a real key\n");
    write(&home.join(".ssh/id_ed25519"), "not a real key\n");
    let folder = project.to_string_lossy().into_owned();
    let tools = [
        ("qoder", "Glob"),
        ("claude-code", "Glob"),
        ("devin", "glob"),
    ];
    for (harness, tool) in tools {
        for input in [
            json!({"pattern": "**/*"}),
            json!({"pattern": "**/*.tsx", "path": folder}),
            json!({"pattern": "scripts/**/*identity*"}),
            json!({"pattern": "**/*.env*", "path": "src"}),
        ] {
            let payload = qoder_payload(tool, input.clone(), &project);
            assert_eq!(
                evaluate(harness, &payload, &home, &project),
                ("allow".into(), SEARCH_SCOPE.into()),
                "{harness} {input}"
            );
        }
        // Outside the project the walk still may not reach a secret.
        for input in [
            json!({"pattern": "**/*", "path": home.join(".ssh").to_string_lossy()}),
            json!({"pattern": "**/*", "path": home.to_string_lossy()}),
            json!({"pattern": "../**/*"}),
        ] {
            let payload = qoder_payload(tool, input.clone(), &project);
            let decision = evaluate(harness, &payload, &home, &project);
            assert_ne!(decision.0, "allow", "{harness} {input}");
        }
    }
    // A link out of the project would list the folder it points at.
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(home.join(".ssh"), project.join("keys")).unwrap();
        for (harness, tool) in tools {
            let payload = qoder_payload(tool, json!({"pattern": "**/*"}), &project);
            let decision = evaluate(harness, &payload, &home, &project);
            assert_ne!(decision.0, "allow", "{harness}");
        }
    }
}

#[test]
fn qoder_host_metadata_tools_run_without_review() {
    let (home, project) = fixture();
    for (tool, input) in [
        ("Skill", json!({"skill": "review-loop"})),
        (
            "Skill",
            json!({"skill": "design-pass", "args": "tidy the mobile header"}),
        ),
        (
            "TodoWrite",
            json!({"todos": [{"content": "Fix the header", "status": "pending"}]}),
        ),
        (
            "TodoWrite",
            json!({"todos": [
                {"description": "Fix the header", "status": "in_progress"},
                {"description": "Check the menu", "status": "blocked"},
                {"description": "Drop the old banner", "status": "cancelled"},
            ]}),
        ),
        ("TaskStop", json!({"task_id": "task-1"})),
    ] {
        let decision = qoder(tool, input.clone(), &home, &project);
        assert_eq!(
            decision,
            ("allow".into(), TASK_METADATA.into()),
            "{tool} {input}"
        );
    }
    for context in [skill_context(), {
        let mut context = skill_context();
        context.as_object_mut().unwrap().remove("plugin");
        context
    }] {
        let mut payload = qoder_payload("Skill", json!({"skill": "review-loop"}), &project);
        payload["skill_context"] = context;
        let decision = evaluate("qoder", &payload, &home, &project);
        assert_eq!(decision, ("allow".into(), TASK_METADATA.into()));
    }
}

#[test]
fn qoder_host_fields_must_keep_their_shape() {
    let (home, project) = fixture();
    let skill = |change: &fn(&mut Value)| {
        let mut payload = qoder_payload("Skill", json!({"skill": "review-loop"}), &project);
        payload["skill_context"] = skill_context();
        change(&mut payload);
        evaluate("qoder", &payload, &home, &project).0
    };
    let changes: [fn(&mut Value); 8] = [
        |payload| payload["skill_context"]["command"] = json!("echo unsafe"),
        |payload| payload["skill_context"]["skill_name"] = json!(["review-loop"]),
        |payload| payload["skill_context"]["plugin"]["install"] = json!({"run": "x"}),
        |payload| payload["skill_context"]["plugin"] = json!("review"),
        |payload| payload["skill_context"] = json!("review-loop"),
        |payload| payload["workspace_dirs"] = json!("/projects"),
        |payload| payload["workspace_dirs"] = json!([{"path": "/projects"}]),
        |payload| payload["tool_input"]["skill"] = json!("../review"),
    ];
    for (index, change) in changes.iter().enumerate() {
        assert_ne!(skill(change), "allow", "change {index}");
    }
    // The skill record belongs to `Skill` alone.
    let mut payload = qoder_payload("TodoWrite", json!({"todos": []}), &project);
    payload["skill_context"] = skill_context();
    assert_ne!(evaluate("qoder", &payload, &home, &project).0, "allow");
}
