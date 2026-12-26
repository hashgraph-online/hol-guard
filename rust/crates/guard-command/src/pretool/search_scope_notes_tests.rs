//! Searches of agent notes from a work folder outside the home folder, as an
//! agent in a checkout sends them.

use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static FIXTURE_COUNTER: AtomicU64 = AtomicU64::new(0);

const TOPICS: &str = ".grok/memory-v2/workspaces/acme-1a2b/topics";

/// The fixture's folders, removed again when the test ends.
struct Folders {
    root: PathBuf,
}

impl Drop for Folders {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// A home holding notes, and a checkout beside it rather than inside it. Both
/// last as long as the returned [`Folders`].
fn fixture() -> (PathBuf, PathBuf, Folders) {
    let nonce = FIXTURE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target")
        .join(format!("guard-note-search-{}-{nonce}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let (home, work) = (root.join("home"), root.join("work"));
    write(&work.join(".git/HEAD"), "ref: refs/heads/main\n");
    write(&home.join(TOPICS).join("runner.md"), "# Runner\n");
    write(&home.join(TOPICS).join("release.md"), "# Release\n");
    write(&home.join(".grok/auth.json"), "{}\n");
    write(&home.join(".codex/plans/queue/plan.md"), "# Queue\n");
    (
        crate::runtime_read_paths::canonicalize_text(&home).unwrap(),
        crate::runtime_read_paths::canonicalize_text(&work).unwrap(),
        Folders { root },
    )
}

fn write(path: &Path, contents: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, contents).unwrap();
}

fn action(harness: &str, tool: &str, input: Value, home: &Path, work: &Path) -> String {
    let payload = if harness == "grok" {
        json!({
            "hook_event_name": "PreToolUse", "hookEventName": "PreToolUse",
            "tool_name": tool, "toolName": tool,
            "tool_input": input, "toolInput": input,
            "tool_input_truncated": false, "toolInputTruncated": false,
        })
    } else {
        json!({"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": input})
    };
    crate::pretool::evaluate_pre_tool_envelope_with_context(
        harness,
        "PreToolUse",
        &payload,
        None,
        None,
        home.to_str(),
        work.to_str(),
    )
    .minimum_action
}

fn shell(command: &str, home: &Path, work: &Path) -> String {
    action(
        "claude-code",
        "Bash",
        json!({ "command": command }),
        home,
        work,
    )
}

fn text(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

#[test]
fn a_shell_search_of_agent_notes_runs_from_any_folder() {
    let (home, work, _folders) = fixture();
    let topics = text(&home.join(TOPICS));
    let plans = text(&home.join(".codex/plans/queue"));
    for command in [
        format!("rg -n \"runner|release\" {topics}"),
        format!("rg -n -g '*.md' runner {topics}"),
        format!("rg -l runner {topics} | head -5"),
        format!("grep -rn Runner {topics}"),
        format!("grep -rn Runner {topics} --include='*.md'"),
        format!("grep -rin queue {plans} | head -20"),
    ] {
        assert_eq!(shell(&command, &home, &work), "allow", "{command}");
    }
}

#[test]
fn a_harness_search_of_agent_notes_runs_from_any_folder() {
    let (home, work, _folders) = fixture();
    let topics = text(&home.join(TOPICS));
    for (harness, glob) in [
        ("grok", None),
        ("grok", Some("*.md")),
        ("claude-code", None),
        ("claude-code", Some("*.md")),
        ("qoder", Some("*.md")),
    ] {
        let mut input = json!({"pattern": "runner|PASS", "path": topics});
        if let Some(glob) = glob {
            input["glob"] = Value::from(glob);
        }
        assert_eq!(
            action(harness, "Grep", input, &home, &work),
            "allow",
            "{harness} {glob:?}"
        );
    }
}

/// A search prints what it opens, so it may open only what a direct read of
/// the same file would print without a question.
#[test]
fn a_file_no_direct_read_allows_keeps_the_search_under_review() {
    for (name, narrowed) in [
        ("index.sqlite", "allow"),
        ("session.jsonl", "allow"),
        ("credentials.json", "allow"),
        (".hidden.txt", "allow"),
        (".hidden.md", "review"),
        ("github-token.md", "review"),
        ("secrets/notes.md", "review"),
    ] {
        let (home, work, _folders) = fixture();
        let topics = home.join(TOPICS);
        write(&topics.join(name), "synthetic\n");
        let topics = text(&topics);
        let whole = shell(&format!("grep -rn Runner {topics}"), &home, &work);
        assert_ne!(whole, "allow", "{name}");
        let command = format!("grep -rn Runner {topics} --include='*.md'");
        let only_notes = shell(&command, &home, &work);
        assert_eq!(only_notes == "allow", narrowed == "allow", "{name}");
    }
}

#[test]
fn a_search_beside_or_through_the_notes_keeps_review() {
    let (home, work, _folders) = fixture();
    let topics = text(&home.join(TOPICS));
    let grok = text(&home.join(".grok"));
    for command in [
        format!("rg -n runner {topics} {grok}/auth.json"),
        format!("rg -n runner {grok}"),
        format!("grep -rn runner {topics}/../../../../"),
        format!("rg -n --no-ignore --hidden runner {topics}/../../../.."),
        format!("rg --pre 'sh -c id' runner {topics}"),
    ] {
        assert_ne!(shell(&command, &home, &work), "allow", "{command}");
    }
}

/// An exclusion leaves names out and selects none, so every other file is
/// still opened.
#[test]
fn an_exclusion_does_not_hide_the_files_it_leaves_in() {
    let (home, work, _folders) = fixture();
    let topics = home.join(TOPICS);
    write(&topics.join("session.jsonl"), "{}\n");
    let topics = text(&topics);
    let input = json!({"pattern": "runner|PASS", "path": topics, "glob": "!*.md"});
    assert_ne!(action("claude-code", "Grep", input, &home, &work), "allow");
    let command = format!("rg -n -g '!*.md' runner {topics}");
    assert_ne!(shell(&command, &home, &work), "allow");
}

/// `~//<absolute notes path>` is not that notes folder. Bash reads
/// `$HOME/<absolute without its first slash>`. Joining the absolute remainder
/// would inspect the notes themselves and admit the other tree.
#[test]
fn a_tilde_with_an_extra_slash_names_the_path_the_shell_reads() {
    let (home, work, _folders) = fixture();
    let home_text = text(&home);
    let work_text = text(&work);
    let relative = home
        .join(TOPICS)
        .strip_prefix(&home)
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let spelled = format!("~/{relative}");
    assert!(super::note_tree_proven(
        &spelled,
        None,
        Some(&home_text),
        Some(&work_text),
    ));
    let topics = text(&home.join(TOPICS));
    let doubled = format!("~/{topics}");
    assert!(!super::note_tree_proven(
        &doubled,
        None,
        Some(&home_text),
        Some(&work_text),
    ));
    let mut context = crate::pretool::PathContext {
        home_dir: Some(&home_text),
        cwd: Some(&work_text),
        shell_home_matches: true,
        ..crate::pretool::PathContext::default()
    };
    assert!(super::rg_note_tree_proven(&spelled, &[], context));
    assert!(!super::rg_note_tree_proven(&doubled, &[], context));
    context.shell_home_matches = false;
    assert!(!super::rg_note_tree_proven(&spelled, &[], context));
}

#[cfg(unix)]
#[test]
fn a_link_to_the_notes_folder_keeps_review() {
    let (home, work, _folders) = fixture();
    let topics = home.join(TOPICS);
    let alias = work.join("topics");
    std::os::unix::fs::symlink(&topics, &alias).unwrap();
    let command = format!("rg -n runner {}", text(&alias));
    assert_ne!(shell(&command, &home, &work), "allow");
}

#[cfg(unix)]
#[test]
fn a_link_among_the_notes_keeps_review() {
    let (home, work, _folders) = fixture();
    let topics = home.join(TOPICS);
    write(&home.join(".grok/sessions/notes.md"), "# Notes\n");
    std::os::unix::fs::symlink(home.join(".grok/sessions"), topics.join("linked")).unwrap();
    let command = format!("grep -Rn Notes {}", text(&topics));
    assert_ne!(shell(&command, &home, &work), "allow");
}
