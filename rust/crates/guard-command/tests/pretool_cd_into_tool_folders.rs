#![cfg(unix)]
//! A `cd` into a tool's own folder in the user home, then a listing or a
//! printed file, as in `cd ~/.agents/skills/release-notes && cat SKILL.md`.
//!
//! Each such read answers as its direct spelling does, and no command may
//! answer more freely behind the `cd` than it does without it.
use guard_command::pretool::{evaluate_pre_tool_envelope_with_execution_context, PathContext};
use serde_json::json;
use std::path::{Path, PathBuf};

const FOLDERS: &[&str] = &[
    "~/.agents/skills/release-notes",
    "~/.config/tool",
    "~/.codex",
    "~/.claude",
    "~/.local/bin",
    "~/.codex/sessions",
];
const FILES: &[&str] = &[
    "SKILL.md",
    "notes.md",
    "config.json",
    "config.toml",
    "auth.json",
    "credentials.json",
    "data.jsonl",
    "settings.json",
    "history",
    "run.sh",
    ".env",
    "state.db",
    "package.json",
];

struct Home {
    root: PathBuf,
    path: PathBuf,
}

impl std::ops::Deref for Home {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.path
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn home(name: &str) -> Home {
    use std::os::unix::fs::PermissionsExt;
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/pretool-cd-into-tool-folders")
        .join(format!(
            "{name}-{}-{}",
            std::process::id(),
            crate::unique_nanos::unique_nanos()
        ));
    let home = root.join("home");
    for folder in FOLDERS {
        let folder = home.join(&folder[2..]);
        std::fs::create_dir_all(&folder).unwrap();
        for file in FILES {
            std::fs::write(folder.join(file), "# Rules\n").unwrap();
        }
    }
    for folder in [
        ".claude/skills",
        ".claude/projects/p",
        ".ssh",
        ".aws",
        "work/project",
    ] {
        std::fs::create_dir_all(home.join(folder)).unwrap();
    }
    std::fs::write(home.join(".ssh/id_ed25519"), "fixture\n").unwrap();
    std::fs::write(home.join(".claude/projects/p/data.jsonl"), "{}\n").unwrap();
    std::fs::write(home.join(".aws/credentials"), "fixture\n").unwrap();
    for folder in [
        "",
        ".claude",
        ".claude/skills",
        ".agents",
        ".agents/skills",
        ".agents/skills/release-notes",
        ".config",
        ".config/tool",
        ".local",
        ".local/bin",
        ".codex",
        ".codex/sessions",
    ] {
        let mode = std::fs::Permissions::from_mode(0o755);
        std::fs::set_permissions(home.join(folder), mode).unwrap();
    }
    std::os::unix::fs::symlink(
        home.join(".agents/skills/release-notes"),
        home.join(".claude/skills/release-notes"),
    )
    .unwrap();
    Home {
        root,
        path: std::fs::canonicalize(home).unwrap(),
    }
}

fn action(home: &Path, harness: &str, command: &str) -> String {
    let environment = guard_contracts::GuardExecutionEnvironmentV1 {
        path: std::env::var("PATH").unwrap(),
        environment_names: vec!["HOME".into(), "PATH".into()],
        environment_digest: "0".repeat(64),
        home: Some(home.to_str().unwrap().to_owned()),
        ..Default::default()
    };
    let cwd = home.join("work/project");
    evaluate_pre_tool_envelope_with_execution_context(
        harness,
        "PreToolUse",
        &json!({"tool_name": "bash", "tool_input": {"command": command}}),
        None,
        None,
        PathContext {
            home_dir: home.to_str(),
            cwd: cwd.to_str(),
            ..PathContext::default()
        },
        Some(&environment),
    )
    .minimum_action
}

/// `warn` still lets the command run, so a negative case must not accept it.
fn asks(home: &Path, harness: &str, command: &str) -> bool {
    !matches!(action(home, harness, command).as_str(), "allow" | "warn")
}

#[test]
fn an_option_value_is_not_checked_as_a_file_after_the_cd() {
    use std::os::unix::fs::PermissionsExt;
    let home = home("option-values");
    let skill = home.join(".agents/skills/release-notes");
    std::fs::create_dir_all(skill.join("2")).unwrap();
    std::fs::set_permissions(skill.join("2"), std::fs::Permissions::from_mode(0o775)).unwrap();
    std::fs::create_dir_all(skill.join("shared")).unwrap();
    std::fs::write(skill.join("shared/notes.md"), "# Notes\n").unwrap();
    std::fs::set_permissions(skill.join("shared"), std::fs::Permissions::from_mode(0o775)).unwrap();
    std::fs::create_dir_all(skill.join(".private")).unwrap();
    std::fs::write(skill.join(".private/notes.md"), "# Notes\n").unwrap();
    for harness in ["claude-code", "codex", "omp"] {
        for command in [
            "cd ~/.agents/skills/release-notes && head -qn 2 SKILL.md",
            "cd ~/.agents/skills/release-notes && head -qn2 SKILL.md",
            "cd ~/.agents/skills/release-notes && tail -qn 2 SKILL.md",
            "cd ~/.agents/skills/release-notes && sort --parallel 2 SKILL.md",
            "cd ~/.agents/skills/release-notes && sort --buffer-size 2 SKILL.md",
            "cd ~/.agents/skills/release-notes && uniq -cf 2 SKILL.md",
            "cd ~/.agents/skills/release-notes && uniq --skip-fields 2 SKILL.md",
        ] {
            assert_eq!(
                action(&home, harness, command),
                "allow",
                "{harness}: {command}"
            );
        }
        for command in [
            "cd ~/.agents/skills/release-notes && head -qn 2 shared/notes.md",
            "cd ~/.agents/skills/release-notes && sort --parallel 2 .private/notes.md",
            "cd ~/.agents/skills/release-notes && cat 2/notes.md",
        ] {
            assert!(
                asks(&home, harness, command),
                "{harness}: {command}"
            );
        }
    }
}

#[test]
fn a_stat_format_is_not_checked_as_a_hidden_file_after_the_cd() {
    let home = home("stat-format");
    for harness in ["claude-code", "codex", "omp"] {
        for command in [
            "cd ~/.agents/skills/release-notes && stat -c '%n' SKILL.md",
            "cd ~/.agents/skills/release-notes && stat -f '.%N' SKILL.md",
            "cd ~/.agents/skills/release-notes && stat -f '%N' SKILL.md",
            "cd ~/.agents/skills/release-notes && stat -t '%N' SKILL.md",
        ] {
            assert_eq!(
                action(&home, harness, command),
                "allow",
                "{harness}: {command}"
            );
        }
        assert!(
            asks(
                &home,
                harness,
                "cd ~/.agents/skills/release-notes && stat -f .env SKILL.md"
            ),
            "{harness}: hidden stat operand"
        );
    }
}

#[test]
fn an_existing_stat_format_name_keeps_its_route_check() {
    let home = home("stat-format-link");
    let skill = home.join(".agents/skills/release-notes");
    std::fs::create_dir_all(skill.join(".private")).unwrap();
    std::fs::write(skill.join(".private/notes.md"), "# Notes\n").unwrap();
    std::os::unix::fs::symlink(skill.join(".private/notes.md"), skill.join("%N")).unwrap();
    std::os::unix::fs::symlink(home.join(".ssh/id_ed25519"), skill.join("%s")).unwrap();
    std::fs::write(skill.join("%n"), "# Rules\n").unwrap();
    for harness in ["claude-code", "codex", "omp"] {
        for command in [
            "cd ~/.agents/skills/release-notes && stat %N SKILL.md",
            "cd ~/.agents/skills/release-notes && stat -L %N SKILL.md",
            "cd ~/.agents/skills/release-notes && stat -L %s SKILL.md",
            "cd ~/.agents/skills/release-notes && stat -- %N SKILL.md",
        ] {
            assert!(
                asks(&home, harness, command),
                "{harness}: {command}"
            );
        }
        assert_eq!(
            action(
                &home,
                harness,
                "cd ~/.agents/skills/release-notes && stat %n SKILL.md"
            ),
            "allow",
            "{harness}: visible format-shaped file"
        );
    }
}

#[test]
fn a_piped_grep_terminator_and_an_owner_only_parent_link_are_allowed() {
    use std::os::unix::fs::PermissionsExt;
    let home = home("grep-and-parent-link");
    let skill = home.join(".agents/skills/release-notes");
    std::fs::create_dir_all(skill.join("docs")).unwrap();
    std::fs::set_permissions(skill.join("docs"), std::fs::Permissions::from_mode(0o755)).unwrap();
    std::os::unix::fs::symlink("docs/../SKILL.md", skill.join("guide.md")).unwrap();
    let shared = skill.join("shared");
    std::fs::create_dir_all(&shared).unwrap();
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o775)).unwrap();
    std::os::unix::fs::symlink("shared/../SKILL.md", skill.join("via-shared.md")).unwrap();
    for harness in ["claude-code", "codex", "omp"] {
        for command in [
            "cd ~/.agents/skills/release-notes && cat SKILL.md | grep -- Rules",
            "cd ~/.agents/skills/release-notes && cat guide.md",
        ] {
            assert_eq!(
                action(&home, harness, command),
                "allow",
                "{harness}: {command}"
            );
        }
        assert!(
            asks(
                &home,
                harness,
                "cd ~/.agents/skills/release-notes && cat via-shared.md"
            ),
            "{harness}: link through a folder someone else can change"
        );
    }
}

#[test]
fn a_trailing_echo_report_does_not_hide_the_skill_read() {
    let home = home("trailing-report");
    for harness in ["claude-code", "codex", "omp"] {
        assert_eq!(
            action(
                &home,
                harness,
                "cd ~/.agents/skills/release-notes && cat SKILL.md; echo done"
            ),
            "allow",
            "{harness}: trailing report"
        );
        assert!(
            asks(
                &home,
                harness,
                "cd ~/.agents/skills/release-notes; cat SKILL.md"
            ),
            "{harness}: read after a failed cd"
        );
    }
}

#[test]
fn a_parent_step_after_a_symlink_still_checks_the_folder_it_leaves() {
    use std::os::unix::fs::PermissionsExt;
    let home = home("folded-parent");
    let skill = home.join(".agents/skills/release-notes");
    std::fs::create_dir_all(skill.join("docs/shared")).unwrap();
    std::fs::write(skill.join("docs/SKILL.md"), "# Rules\n").unwrap();
    std::fs::set_permissions(skill.join("docs"), std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(skill.join("docs/shared"), std::fs::Permissions::from_mode(0o755)).unwrap();
    std::os::unix::fs::symlink("docs", skill.join("alias")).unwrap();
    let command = "cd ~/.agents/skills/release-notes && cat alias/shared/../SKILL.md";
    for harness in ["claude-code", "codex", "omp"] {
        assert_eq!(
            action(&home, harness, command),
            "allow",
            "{harness}: owner-only parent step"
        );
    }
    std::fs::set_permissions(skill.join("docs/shared"), std::fs::Permissions::from_mode(0o775)).unwrap();
    for harness in ["claude-code", "codex", "omp"] {
        assert!(
            asks(&home, harness, command),
            "{harness}: parent step out of a folder someone else can change"
        );
    }
}

#[test]
fn listing_or_printing_after_entering_a_tool_folder_is_allowed() {
    let home = home("allowed");
    for harness in ["claude-code", "codex", "omp"] {
        for command in [
            "cd ~/.agents/skills/release-notes && ls",
            "cd ~/.agents/skills/release-notes && cat SKILL.md",
            "cd ~/.agents/skills/release-notes && ls -la && sed -n 1,40p SKILL.md",
            "cd ~/.agents/skills/release-notes && sed -nE '1,5p' SKILL.md",
            "cd ~/.agents/skills/release-notes && sed -En '1,5p' SKILL.md",
            "cd ~/.agents/skills/release-notes && sed -E -n '1,5p' SKILL.md",
            "cd ~/.agents/skills/release-notes && sort -rt '[' SKILL.md",
            "cd ~/.agents/skills/release-notes && wc -l SKILL.md notes.md",
            "cd ~/.agents/skills/release-notes && cat SKILL.md | grep -n Rules | head -3",
            "cd ~/.agents/skills/release-notes && cat SKILL.md | grep '[A-Z]'",
            "cd ~/.agents/skills/release-notes && cat SKILL.md | grep '.*Rules'",
            "cd ~/.agents/skills/release-notes && cut -d '[' -f 1 SKILL.md",
            "cd ~/.agents/skills/release-notes && cat -- SKILL.md",
            "cd ~/.agents/skills/release-notes && sed -n '/^[A-Z]/p' SKILL.md",
            "cd ~/.agents/skills/release-notes && sed -n -e 1p -e '/[A-Z]/p' SKILL.md",
            "cd ~/.claude/skills/release-notes && head -20 SKILL.md",
            "cd ~/.claude/skills && ls",
            "cd ~/.claude && ls -la",
            "cd ~/.config/tool && ls",
            "cd ~/.local/bin && ls | head -5",
        ] {
            assert_eq!(
                action(&home, harness, command),
                "allow",
                "{harness}: {command}"
            );
        }
    }
}

#[test]
fn no_command_answers_more_freely_behind_the_cd() {
    let home = home("parity");
    let mut pairs = Vec::new();
    for folder in FOLDERS {
        for file in FILES {
            for reader in [
                "cat",
                "head -3",
                "grep -n x",
                "rg -n x",
                "sed -n 1,5p",
                "wc -l",
                "jq .",
                "sort",
                "stat",
                "bash",
                "python3",
                "touch",
                "rm",
                "sed -i s/a/b/",
                "wc --files0-from",
                "sort -o out.txt",
                "tail -f",
            ] {
                pairs.push((
                    format!("{reader} {folder}/{file}"),
                    format!("cd {folder} && {reader} {file}"),
                ));
            }
        }
        for (direct, entered) in [
            ("ls DIR", "ls"),
            ("ls -R DIR", "ls -R"),
            ("rg -n x DIR", "rg -n x"),
            ("grep -rn x DIR", "grep -rn x ."),
            ("fd . DIR", "fd ."),
            ("find DIR -type f", "find . -type f"),
            ("cat DIR/*.json", "cat *.json"),
            ("cat DIR/*", "cat *"),
            ("git -C DIR status", "git status"),
            ("cat DIR/../x.md", "cat ../x.md"),
            ("cat DIR/notes.md > DIR/out.md", "cat notes.md > out.md"),
            ("cat DIR/auth.json | grep -n x", "cat auth.json | grep -n x"),
            ("ls DIR | grep -rn x DIR", "ls | grep -rn x"),
            ("ls DIR | xargs cat", "ls | xargs cat"),
        ] {
            pairs.push((
                direct.replace("DIR", folder),
                format!("cd {folder} && {entered}"),
            ));
        }
    }
    let looser: Vec<String> = pairs
        .into_iter()
        .filter(|(direct, entered)| {
            matches!(
                action(&home, "claude-code", entered).as_str(),
                "allow" | "warn"
            ) && !matches!(
                action(&home, "claude-code", direct).as_str(),
                "allow" | "warn"
            )
        })
        .map(|(_, entered)| entered)
        .collect();
    assert!(looser.is_empty(), "{looser:#?}");
}

#[test]
fn a_credential_store_or_an_odd_folder_keeps_its_review() {
    let home = home("refused");
    std::os::unix::fs::symlink(home.join(".ssh"), home.join(".claude/skills/keys")).unwrap();
    std::os::unix::fs::symlink(home.join(".ssh"), home.join(".config/keys")).unwrap();
    for harness in ["claude-code", "codex", "omp"] {
        for command in [
            "cd ~/.ssh && ls",
            "cd ~/.ssh && cat id_ed25519",
            "cd ~/.aws && cat credentials",
            "cd ~/.claude/skills/keys && cat id_ed25519",
            "cd ~/.config/keys && ls",
            "cd ~/.agents/skills/release-notes && cat ../../../.ssh/id_ed25519",
            "cd ~/.agents/skills/release-notes && bash run.sh",
            "cd ~/.agents/skills/release-notes && git status",
            "cd ~/.agents/skills/release-notes && ls && rm notes.md",
            "cd ~/.codex && cat auth.json",
            "cd ~/.claude/projects/p && ls -la",
            "cd ~/.claude/projects/p && cat data.jsonl",
        ] {
            assert!(
                asks(&home, harness, command),
                "{harness}: {command}"
            );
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
            assert!(
                asks(&home, harness, command),
                "{harness}: {command}"
            );
        }
    }
}
