use super::{plan_note_name, plan_note_path, plan_path};
use std::path::{Path, PathBuf};

fn scratch(name: &str) -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/plan-note-writes")
        .join(format!("{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("home/.codex/plans")).unwrap();
    std::fs::create_dir_all(root.join("home/.claude/plans")).unwrap();
    std::fs::create_dir_all(root.join("home/.claude/projects/-work-example-app/memory/archive"))
        .unwrap();
    root.canonicalize().unwrap()
}

#[test]
fn a_topic_note_directly_inside_a_claude_memory_folder_qualifies() {
    let root = scratch("memory");
    let home = root.join("home");
    for relative in [
        ".claude/projects/-work-example-app/memory/review-flow.md",
        ".claude/projects/-work-example-app/memory/Release Notes.md",
        ".claude/projects/-work-example-app/memory/user-role.MD",
    ] {
        assert!(plan_note_path(&home.join(relative), &home), "{relative}");
    }
    for relative in [
        // The index is loaded into every session, like an instruction file.
        ".claude/projects/-work-example-app/memory/MEMORY.md",
        ".claude/projects/-work-example-app/memory/memory.md",
        ".claude/projects/-work-example-app/memory/CLAUDE.md",
        ".claude/projects/-work-example-app/memory/.hidden.md",
        ".claude/projects/-work-example-app/memory/notes.txt",
        ".claude/projects/-work-example-app/memory/settings.json",
        ".claude/projects/-work-example-app/memory/archive/old.md",
        ".claude/projects/-work-example-app/review-flow.md",
        ".claude/projects/-work-example-app/session.jsonl",
        ".claude/projects/.hidden/memory/review-flow.md",
        ".claude/projects/review-flow.md",
        ".claude/memory/review-flow.md",
        ".claude/projects/-work-example-app/memories/review-flow.md",
        ".codex/projects/-work-example-app/memory/review-flow.md",
        ".claude/projects/-work-example-app/memory",
    ] {
        assert!(!plan_note_path(&home.join(relative), &home), "{relative}");
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_missing_memory_folder_does_not_qualify() {
    let root = scratch("memory-missing");
    let home = root.join("home");
    assert!(!plan_note_path(
        &home.join(".claude/projects/-work-other-app/memory/review-flow.md"),
        &home
    ));
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn only_visible_markdown_names_that_are_not_instruction_files_qualify() {
    for name in [
        "closeout.md",
        "2026-10-19-acme-closeout.md",
        "Acme Plan.md",
        "notes.MD",
        "a.b.md",
    ] {
        assert!(plan_note_name(name), "{name}");
    }
    for name in [
        "",
        ".md",
        ".hidden.md",
        "notes.txt",
        "hooks.json",
        "config.toml",
        "closeout",
        "closeout.md.sh",
        "closeout.mdx",
        "AGENTS.md",
        "agents.md",
        "Claude.md",
        "GEMINI.md",
        "copilot-instructions.md",
        "a:stream.md",
        "a\\b.md",
        "a\nb.md",
    ] {
        assert!(!plan_note_name(name), "{name:?}");
    }
}

#[test]
fn a_note_directly_inside_a_plan_directory_qualifies() {
    let root = scratch("direct");
    let home = root.join("home");
    for relative in [
        ".codex/plans/closeout.md",
        ".claude/plans/closeout.md",
        ".codex/plans/Closeout Report.md",
    ] {
        assert!(plan_note_path(&home.join(relative), &home), "{relative}");
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn nothing_else_below_a_harness_home_qualifies() {
    let root = scratch("others");
    let home = root.join("home");
    for relative in [
        ".codex/hooks.json",
        ".codex/config.toml",
        ".codex/AGENTS.md",
        ".codex/notes.md",
        ".codex/rules/default.md",
        ".codex/skills/demo/SKILL.md",
        ".codex/plans/AGENTS.md",
        ".codex/plans/notes.txt",
        ".codex/plans/hooks.json",
        ".codex/plans/.hidden.md",
        ".codex/plans/evidence/AGENTS.md",
        ".codex/plans/evidence/notes.txt",
        ".codex/plans/evidence/.hidden.md",
        ".codex/plans/.git/closeout.md",
        ".codex/plans/evidence/.claude/closeout.md",
        ".codex/plans/skills/closeout.md",
        ".codex/plans/evidence/Hooks/closeout.md",
        ".codex/plans/a/b/c/d/closeout.md",
        ".codex/rules/evidence/closeout.md",
        ".codex/plan/closeout.md",
        ".codex/Plans/closeout.md",
        ".claude/settings.md",
        ".claude/plans/CLAUDE.md",
        ".agent/artifacts/closeout.md",
        ".agents/plans/closeout.md",
        ".config/plans/closeout.md",
        "plans/closeout.md",
        ".codex/plans",
    ] {
        assert!(!plan_note_path(&home.join(relative), &home), "{relative}");
    }
    // Outside the home nothing qualifies, and a home must lie inside no
    // harness directory.
    assert!(!plan_note_path(
        &root.join(".codex/plans/closeout.md"),
        &home
    ));
    let nested = root.join(".claude/home");
    assert!(!plan_note_path(
        &nested.join(".codex/plans/closeout.md"),
        &nested
    ));
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_missing_plan_directory_does_not_qualify() {
    let root = scratch("missing");
    let home = root.join("home");
    std::fs::remove_dir_all(home.join(".codex/plans")).unwrap();
    assert!(!plan_note_path(
        &home.join(".codex/plans/closeout.md"),
        &home
    ));
    assert!(plan_note_path(
        &home.join(".claude/plans/closeout.md"),
        &home
    ));
    std::fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn a_plan_directory_that_is_a_link_does_not_qualify() {
    let root = scratch("linked");
    let home = root.join("home");
    std::fs::remove_dir_all(home.join(".claude/plans")).unwrap();
    std::fs::create_dir_all(root.join("elsewhere")).unwrap();
    std::os::unix::fs::symlink(root.join("elsewhere"), home.join(".claude/plans")).unwrap();
    // The caller passes the resolved path; the link directory is not a plan
    // directory by its own metadata either.
    assert!(!plan_note_path(
        &home.join(".claude/plans/closeout.md"),
        &home
    ));
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_note_in_a_plans_own_folder_qualifies_whether_or_not_the_folder_exists() {
    let root = scratch("folders");
    let home = root.join("home");
    std::fs::create_dir_all(home.join(".codex/plans/acme-launch")).unwrap();
    for relative in [
        ".codex/plans/acme-launch/notes.md",
        ".codex/plans/acme-launch/evidence/run-1/notes.md",
        ".codex/plans/new-plan/notes.md",
        ".claude/plans/new-plan/PROOF-2026-11-02.md",
    ] {
        assert!(plan_note_path(&home.join(relative), &home), "{relative}");
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn only_a_plans_own_folder_may_be_made() {
    let root = scratch("made");
    let home = root.join("home");
    for relative in [
        ".codex/plans/acme-launch",
        ".codex/plans/acme-launch/evidence/run-1",
        ".claude/plans/acme-launch",
    ] {
        assert!(plan_path(&home.join(relative), &home, true), "{relative}");
        assert!(!plan_path(&home.join(relative), &home, false), "{relative}");
    }
    for relative in [
        ".codex/plans",
        ".codex/acme-launch",
        ".codex/skills/acme-launch",
        ".codex/plans/.hidden",
        ".codex/plans/skills/acme-launch",
        ".codex/plans/a/b/c/d",
        ".claude/projects/-work-example-app/memory/acme",
        ".agents/plans/acme-launch",
    ] {
        assert!(!plan_path(&home.join(relative), &home, true), "{relative}");
    }
    std::fs::remove_dir_all(home.join(".codex/plans")).unwrap();
    assert!(!plan_path(
        &home.join(".codex/plans/acme-launch"),
        &home,
        true
    ));
    std::fs::remove_dir_all(root).unwrap();
}
