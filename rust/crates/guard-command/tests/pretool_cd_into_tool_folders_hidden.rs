#![cfg(unix)]
//! Hidden entries and routes through a folder someone else can change stay
//! under review after a `cd` into a tool folder.

use crate::pretool_cd_into_tool_folders::{action, asks, home};
use std::path::{Path, PathBuf};

/// Removes fixture paths that sit beside the home folder, including when an
/// assertion panics before the test reaches its own cleanup.
struct RemoveOnDrop(Vec<PathBuf>);

impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        for path in &self.0 {
            let _ = std::fs::remove_file(path);
            let _ = std::fs::remove_dir_all(path);
        }
    }
}

#[test]
fn a_hidden_entry_keeps_its_review_behind_the_cd() {
    use std::os::unix::fs::PermissionsExt;
    let home = home("hidden");
    let checkout = home.join(".workspace/app");
    std::fs::create_dir_all(checkout.join(".git")).unwrap();
    std::fs::write(checkout.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(checkout.join(".git/config"), "[core]\n").unwrap();
    for folder in [checkout.clone(), home.join(".config/tool")] {
        std::fs::create_dir_all(folder.join(".private")).unwrap();
        std::fs::write(folder.join(".private/notes.md"), "# Notes\n").unwrap();
        std::fs::write(folder.join("notes.md"), "# Notes\n").unwrap();
        std::os::unix::fs::symlink(folder.join(".private"), folder.join("public")).unwrap();
        std::os::unix::fs::symlink(folder.join(".private/notes.md"), folder.join("-notes.md"))
            .unwrap();
    }
    let shared = home.join(".config/tool/shared");
    std::fs::create_dir_all(&shared).unwrap();
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o775)).unwrap();
    let skill = home.join(".agents/skills/release-notes");
    std::fs::create_dir_all(skill.join("shared")).unwrap();
    std::fs::set_permissions(skill.join("shared"), std::fs::Permissions::from_mode(0o775)).unwrap();
    std::os::unix::fs::symlink(skill.join("shared/hop"), skill.join("public.md")).unwrap();
    std::os::unix::fs::symlink(skill.join("SKILL.md"), skill.join("shared/hop")).unwrap();
    for harness in ["claude-code", "codex", "omp"] {
        for command in [
            "cd ~/.workspace/app && cat .private/notes.md",
            "cd ~/.workspace/app && head -3 .git/config",
            "cd ~/.workspace/app && ls && cat ./.private/notes.md",
            "cd ~/.config/tool && cat .private/notes.md",
            "cd ~/.config/tool && sed -n 1,5p .private/notes.md",
            "cd ~/.workspace/app && cat public/notes.md",
            "cd ~/.workspace/app && ls public",
            "cd ~/.config/tool && cat public/notes.md",
            "cd ~/.workspace/app && cat -- -notes.md",
            "cd ~/.agents/skills/release-notes; cat SKILL.md",
            "cd ~/.config/tool && cat shared/notes.md",
            "cd ~/.agents/skills/release-notes && cat public.md",
            "cd ~/.agents/skills/release-notes && sort -tt public.md",
        ] {
            assert!(asks(&home, harness, command), "{harness}: {command}");
        }
    }
}

#[test]
fn a_linked_skill_route_through_a_folder_someone_else_can_change_asks() {
    use std::os::unix::fs::PermissionsExt;
    let home = home("linked-parent");
    let writable = home.join(".agents/writable");
    std::fs::create_dir_all(writable.join("decoy")).unwrap();
    std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(0o777)).unwrap();
    std::fs::set_permissions(
        writable.join("decoy"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    let link = home.join(".claude/skills/release-notes");
    std::fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink(
        "../../.agents/writable/decoy/../../skills/release-notes",
        &link,
    )
    .unwrap();
    for harness in ["claude-code", "codex", "omp"] {
        assert!(
            asks(
                &home,
                harness,
                "cd ~/.claude/skills/release-notes && cat SKILL.md"
            ),
            "{harness}: linked route through a folder someone else can change"
        );
    }
    std::fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink("../../.agents/skills/release-notes", &link).unwrap();
    for harness in ["claude-code", "codex", "omp"] {
        assert_eq!(
            action(
                &home,
                harness,
                "cd ~/.claude/skills/release-notes && cat SKILL.md"
            ),
            "allow",
            "{harness}: owner-only relative link"
        );
    }
}

#[test]
fn a_piped_grep_file_after_a_dash_pattern_keeps_its_review() {
    let home = home("grep-dash-pattern");
    let tool = home.join(".config/tool");
    std::fs::create_dir_all(tool.join(".private")).unwrap();
    std::fs::write(tool.join(".private/notes.md"), "secret\n").unwrap();
    for harness in ["claude-code", "codex", "omp"] {
        assert!(
            asks(
                &home,
                harness,
                "cd ~/.config/tool && cat notes.md | grep -- -n .private/notes.md"
            ),
            "{harness}: grep file after a dash pattern"
        );
        assert_eq!(
            action(
                &home,
                harness,
                "cd ~/.agents/skills/release-notes && cat SKILL.md | grep -e Rules"
            ),
            "allow",
            "{harness}: stdin grep pattern option"
        );
    }
}

#[test]
fn a_linked_skill_route_through_a_symlink_above_home_asks() {
    let home = home("linked-above-home");
    let root = home.parent().and_then(Path::parent).unwrap();
    let hop = root.join(format!(
        "guard-hop-{}-{}",
        std::process::id(),
        crate::unique_nanos::unique_nanos()
    ));
    let attacker = std::path::PathBuf::from(format!("{}-attacker", hop.display()));
    let _cleanup = RemoveOnDrop(vec![hop.clone(), attacker.clone()]);
    std::fs::create_dir_all(attacker.join("a/b")).unwrap();
    std::os::unix::fs::symlink(attacker.join("a/b"), &hop).unwrap();
    let link = home.join(".claude/skills/release-notes");
    std::fs::remove_file(&link).unwrap();
    let skill = home.join(".agents/skills/release-notes");
    let rest = skill.strip_prefix(root).unwrap();
    // `hop` is a symlink to `attacker/a/b`, so three `..` steps return to
    // `root` and the route resolves to the real skill folder.
    let target = format!("{}/../../../{}", hop.display(), rest.display());
    std::os::unix::fs::symlink(&target, &link).unwrap();
    assert_eq!(
        std::fs::canonicalize(&link).unwrap(),
        std::fs::canonicalize(&skill).unwrap(),
        "above-home route resolves to the skill folder"
    );
    for harness in ["claude-code", "codex", "omp"] {
        assert!(
            asks(
                &home,
                harness,
                "cd ~/.claude/skills/release-notes && cat SKILL.md"
            ),
            "{harness}: link route through a symlink above home"
        );
    }
}

#[test]
fn a_rooted_name_inside_the_entered_folder_matches_the_direct_read() {
    let home = home("rooted-inside");
    std::fs::create_dir_all(home.join(".config/tool/.private")).unwrap();
    std::fs::write(home.join(".config/tool/.private/notes.md"), "# Notes\n").unwrap();
    for harness in ["claude-code", "codex", "omp"] {
        for command in [
            "cd ~/.config/tool && ls ~/.config/tool",
            "cd ~/.agents/skills/release-notes && cat ~/.agents/skills/release-notes/SKILL.md",
            "cd ~/.claude/skills/release-notes && cat ~/.claude/skills/release-notes/SKILL.md",
        ] {
            assert_eq!(
                action(&home, harness, command),
                "allow",
                "{harness}: {command}"
            );
        }
        for command in [
            "cd ~/.config/tool && cat ~/.config/tool/.private/notes.md",
            "cd ~/.config/tool && cat ~/.ssh/id_ed25519",
        ] {
            assert!(asks(&home, harness, command), "{harness}: {command}");
        }
    }
}

#[test]
fn a_linked_skill_route_through_a_folder_outside_home_asks() {
    use std::os::unix::fs::PermissionsExt;
    let home = home("linked-outside-home");
    let root = home.parent().and_then(Path::parent).unwrap();
    let detour = root.join(format!(
        "guard-detour-{}-{}",
        std::process::id(),
        crate::unique_nanos::unique_nanos()
    ));
    let _cleanup = RemoveOnDrop(vec![detour.clone()]);
    std::fs::create_dir_all(&detour).unwrap();
    std::fs::set_permissions(&detour, std::fs::Permissions::from_mode(0o777)).unwrap();
    let link = home.join(".claude/skills/release-notes");
    std::fs::remove_file(&link).unwrap();
    let skill = home.join(".agents/skills/release-notes");
    let rest = skill.strip_prefix(root).unwrap();
    let target = format!("{}/../{}", detour.display(), rest.display());
    std::os::unix::fs::symlink(&target, &link).unwrap();
    for harness in ["claude-code", "codex", "omp"] {
        assert!(
            asks(
                &home,
                harness,
                "cd ~/.claude/skills/release-notes && cat SKILL.md"
            ),
            "{harness}: link route through a folder outside home that others can change"
        );
    }
    std::fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink(home.join(".agents/skills/release-notes"), &link).unwrap();
    for harness in ["claude-code", "codex", "omp"] {
        assert_eq!(
            action(
                &home,
                harness,
                "cd ~/.claude/skills/release-notes && cat SKILL.md"
            ),
            "allow",
            "{harness}: direct absolute link"
        );
    }
}
