#![cfg(unix)]
//! Hidden entries and routes through a folder someone else can change stay
//! under review after a `cd` into a tool folder.

use crate::pretool_cd_into_tool_folders::{asks, home};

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
