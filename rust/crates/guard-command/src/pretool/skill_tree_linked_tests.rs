//! Skill folders as installers and tools leave them: a folder in one tool's
//! `skills` tree that links into another tool's tree, and a folder that holds
//! the files its own tooling writes beside the skill.

use super::*;

/// The fixture calls plus the shell searches an agent runs on the folder.
fn search_calls(fixture: &Fixture, folder: &str) -> Vec<(String, (String, String))> {
    let path = fixture.path(folder);
    let mut calls = fixture.calls(&path);
    for command in [
        format!("grep -rl draft {path}"),
        format!("grep -rn draft {path}/scripts"),
    ] {
        let input = json!({ "command": command });
        calls.push((
            format!("claude-code Bash {input}"),
            fixture.run("claude-code", "Bash", input),
        ));
    }
    calls
}

fn link(fixture: &Fixture, target: &std::path::Path, name: &str) {
    std::os::unix::fs::symlink(target, fixture.home.join(".claude/skills").join(name)).unwrap();
}

/// A content search of `~/.claude/skills/<name>` where that folder is a link
/// into `~/.agents/skills/<name>`, the layout skill installers write for each
/// harness. A direct read through the link was admitted; the search asked.
#[test]
fn a_linked_home_skill_folder_is_searched_like_its_target() {
    let fixture = Fixture::new("linked");
    link(
        &fixture,
        &fixture.home.join(".agents/skills/release-notes"),
        "shared-notes",
    );
    link(
        &fixture,
        &fixture.home.join(".codex/skills/release-notes"),
        "codex-notes",
    );
    for folder in [
        ".claude/skills/shared-notes",
        ".claude/skills/shared-notes/scripts",
        ".claude/skills/codex-notes",
    ] {
        for (call, (action, reason)) in search_calls(&fixture, folder) {
            if call.contains(" Read ") || call.contains("/scripts/scripts") {
                continue;
            }
            assert_eq!(action, "allow", "{folder}: {call} {reason}");
        }
    }
}

#[test]
fn a_linked_skill_folder_landing_elsewhere_still_asks() {
    let fixture = Fixture::new("elsewhere");
    let tool_home = fixture.home.join(".codex");
    fs::write(tool_home.join("auth.json"), "{\"draft\": 1}\n").unwrap();
    let notes = fixture.home.join("notes");
    fs::create_dir_all(&notes).unwrap();
    fs::write(
        notes.join("todo.txt"),
        "draft fixture-value-not-a-real-one\n",
    )
    .unwrap();
    link(&fixture, &tool_home, "tool-home");
    link(&fixture, &fixture.home, "whole-home");
    link(&fixture, &notes, "plain-notes");
    for folder in [
        ".claude/skills/tool-home",
        ".claude/skills/whole-home",
        ".claude/skills/plain-notes",
    ] {
        for (call, (action, _)) in search_calls(&fixture, folder) {
            // None of these targets has a `scripts` folder, and a search of a
            // missing folder prints only an error.
            if !(prints_contents(&call) || call.contains(" Bash ")) || call.contains("/scripts") {
                continue;
            }
            assert_ne!(action, "allow", "{folder}: {call}");
        }
    }
}

/// A link into a checkout's own skill tree lands outside every home tool
/// tree, so the search tools keep asking. The shell search resolves its
/// operand and reads the checkout by the project rules, which is not a link
/// question.
#[test]
fn a_linked_folder_into_a_checkout_skill_tree_still_asks_the_search_tools() {
    let fixture = Fixture::new("checkout-link");
    let project_skill = fixture.project.join(".claude/skills/release-notes");
    fs::create_dir_all(project_skill.join("scripts")).unwrap();
    fs::write(project_skill.join("SKILL.md"), "draft\n").unwrap();
    fs::write(project_skill.join("scripts/draft.sh"), "echo draft\n").unwrap();
    link(&fixture, &project_skill, "checkout-notes");
    for (call, (action, _)) in search_calls(&fixture, ".claude/skills/checkout-notes") {
        if !prints_contents(&call) {
            continue;
        }
        assert_ne!(action, "allow", "{call}");
    }
}

#[test]
fn a_linked_skill_folder_others_may_move_still_asks() {
    use std::os::unix::fs::PermissionsExt;
    let fixture = Fixture::new("shared-dir");
    link(
        &fixture,
        &fixture.home.join(".agents/skills/release-notes"),
        "shared-notes",
    );
    let skills = fixture.home.join(".claude/skills");
    fs::set_permissions(&skills, fs::Permissions::from_mode(0o777)).unwrap();
    for (call, (action, _)) in search_calls(&fixture, ".claude/skills/shared-notes") {
        if !prints_contents(&call) {
            continue;
        }
        assert_ne!(action, "allow", "{call}");
    }
}

#[test]
fn a_linked_skill_folder_whose_target_others_may_move_still_asks() {
    use std::os::unix::fs::PermissionsExt;
    for writable in [".agents/skills", ".agents/skills/release-notes"] {
        let fixture = Fixture::new("shared-target");
        link(
            &fixture,
            &fixture.home.join(".agents/skills/release-notes"),
            "shared-notes",
        );
        let folder = fixture.home.join(writable);
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o777)).unwrap();
        for (call, (action, _)) in search_calls(&fixture, ".claude/skills/shared-notes") {
            if !prints_contents(&call) {
                continue;
            }
            assert_ne!(action, "allow", "{writable}: {call}");
        }
    }
}

/// A link that reaches the shared skill through a second link in a folder
/// others may change: that hop could be pointed anywhere after the check.
#[test]
fn a_linked_skill_folder_reached_through_a_second_hop_still_asks() {
    use std::os::unix::fs::PermissionsExt;
    let fixture = Fixture::new("second-hop");
    let shared = fixture.home.join("shared");
    fs::create_dir_all(&shared).unwrap();
    std::os::unix::fs::symlink(
        fixture.home.join(".agents/skills/release-notes"),
        shared.join("hop"),
    )
    .unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();
    link(&fixture, &shared.join("hop"), "hop-notes");
    for (call, (action, _)) in search_calls(&fixture, ".claude/skills/hop-notes") {
        if !prints_contents(&call) {
            continue;
        }
        assert_ne!(action, "allow", "{call}");
    }
}

/// A relative link, the form skill installers write, is the same one hop.
#[test]
fn a_relative_link_into_the_shared_skill_tree_is_searched() {
    let fixture = Fixture::new("relative-link");
    link(
        &fixture,
        std::path::Path::new("../../.agents/skills/release-notes"),
        "relative-notes",
    );
    for (call, (action, reason)) in search_calls(&fixture, ".claude/skills/relative-notes") {
        if call.contains(" Read ") || call.contains("/scripts/scripts") {
            continue;
        }
        assert_eq!(action, "allow", "{call} {reason}");
    }
}

/// When others may change the home folder itself, they may rename the tool
/// home inside it whatever that folder's own mode says.
#[test]
fn a_linked_skill_folder_in_a_home_others_may_change_still_asks() {
    use std::os::unix::fs::PermissionsExt;
    let fixture = Fixture::new("shared-home");
    link(
        &fixture,
        &fixture.home.join(".agents/skills/release-notes"),
        "shared-notes",
    );
    fs::set_permissions(&fixture.home, fs::Permissions::from_mode(0o777)).unwrap();
    for (call, (action, _)) in search_calls(&fixture, ".claude/skills/shared-notes") {
        if !prints_contents(&call) {
            continue;
        }
        assert_ne!(action, "allow", "{call}");
    }
}

#[test]
fn a_secret_behind_a_linked_skill_folder_still_asks() {
    let fixture = Fixture::new("linked-secret");
    let target = fixture.home.join(".agents/skills/release-notes");
    fs::write(
        target.join("credentials.json"),
        "{\"draft\": \"fixture-value-not-a-real-one\"}\n",
    )
    .unwrap();
    link(&fixture, &target, "shared-notes");
    for (call, (action, _)) in search_calls(&fixture, ".claude/skills/shared-notes") {
        // The `scripts` search never reaches the planted file.
        if names_filtered(&call) || call.contains("/scripts") {
            continue;
        }
        assert_ne!(action, "allow", "{call}");
    }
}

/// What Finder, Python and Codex leave in a skill folder they have opened,
/// run or indexed, plus a helper the document runs by name.
fn add_tooling_files(skill: &std::path::Path) {
    let files: [(&str, &[u8]); 7] = [
        (".DS_Store", b"\0\0\0\x01Bud1 draft"),
        ("scripts/check.py", b"print('draft')\n"),
        (
            "scripts/__pycache__/check.cpython-314.pyc",
            b"\xcb\r\r\ndraft",
        ),
        // A helper whose own name holds a dot, compiled at an optimization
        // level: the tag is the last dotted part, not the first.
        ("scripts/release.notes.py", b"print('draft')\n"),
        (
            "scripts/__pycache__/release.notes.cpython-314.opt-1.pyc",
            b"\xcb\r\r\ndraft",
        ),
        (
            "agents/openai.yaml",
            b"interface:\n  display_name: Release draft\n",
        ),
        ("scripts/notes", b"#!/bin/sh\necho draft\n"),
    ];
    for (name, bytes) in files {
        let path = skill.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }
}

#[test]
fn a_skill_folder_holding_its_tooling_files_is_searched() {
    let fixture = Fixture::new("tooling");
    for tree in [".agents/skills", ".codex/skills"] {
        add_tooling_files(&fixture.home.join(tree).join("release-notes"));
    }
    link(
        &fixture,
        &fixture.home.join(".agents/skills/release-notes"),
        "shared-notes",
    );
    for folder in [
        ".agents/skills/release-notes",
        ".codex/skills/release-notes",
        ".claude/skills/shared-notes",
    ] {
        for (call, (action, reason)) in search_calls(&fixture, folder) {
            if call.contains(" Read ") {
                continue;
            }
            assert_eq!(action, "allow", "{folder}: {call} {reason}");
        }
    }
}

/// Each shape is admitted by what it is. The same names in the wrong place,
/// or the same place without the shape, keep their review.
#[test]
fn a_skill_folder_file_outside_the_tooling_shapes_still_asks() {
    let planted: [(&str, &[u8]); 7] = [
        // The metadata and helper shapes hold only beside the skill's own
        // `SKILL.md`, not in a folder further down.
        (
            "references/agents/openai.yaml",
            b"draft: fixture-value-not-a-real-one\n",
        ),
        ("references/scripts/helper", b"#!/bin/sh\necho draft\n"),
        (
            "scripts/__pycache__/orphan.cpython-314.pyc",
            b"\xcb\r\r\ndraft",
        ),
        (
            "agents/settings.yaml",
            b"draft: fixture-value-not-a-real-one\n",
        ),
        (
            "references/openai.yaml",
            b"draft: fixture-value-not-a-real-one\n",
        ),
        ("scripts/session", b"draft fixture-value-not-a-real-one\n"),
        ("references/draft", b"#!/bin/sh\necho draft\n"),
    ];
    for (index, (name, bytes)) in planted.into_iter().enumerate() {
        let fixture = Fixture::new(&format!("off-shape-{index}"));
        let skill = fixture.home.join(".agents/skills/release-notes");
        add_tooling_files(&skill);
        let path = skill.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
        for (call, (action, _)) in search_calls(&fixture, ".agents/skills/release-notes") {
            if !prints_contents(&call) && !call.contains("grep -rl") {
                continue;
            }
            if call.contains("/scripts") && !name.starts_with("scripts/") {
                continue;
            }
            assert_ne!(action, "allow", "{name}: {call}");
        }
    }
}
