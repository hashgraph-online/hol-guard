use super::PatchTarget;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static FIXTURE_COUNTER: AtomicU64 = AtomicU64::new(0);

pub(super) struct Fixture {
    pub(super) home: PathBuf,
    pub(super) workspace: PathBuf,
}

pub(super) fn fixture() -> Fixture {
    let nonce = FIXTURE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target")
        .join(format!("guard-apply-patch-{}-{nonce}", std::process::id()));
    // The target directory survives between CI runs through the build cache,
    // and process ids repeat, so an earlier run's fixture (including its
    // symlinks) can already sit at this path.
    match std::fs::remove_dir_all(&root) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => panic!("failed to clear stale fixture {}: {error}", root.display()),
    }
    let workspace = root.join("home/project");
    std::fs::create_dir_all(workspace.join("src")).unwrap();
    std::fs::create_dir_all(workspace.join(".git")).unwrap();
    std::fs::write(workspace.join("src/settings.ts"), "retryLimit: 3,\n").unwrap();
    std::fs::write(workspace.join(".env"), "TOKEN=synthetic\n").unwrap();
    std::fs::write(workspace.join("AGENTS.md"), "rules\n").unwrap();
    std::fs::write(workspace.join(".git/config"), "[core]\n").unwrap();
    let root = std::fs::canonicalize(root).unwrap();
    // Windows canonicalize yields `\\?\D:\...`; hosts hand Guard plain drive paths.
    let root = PathBuf::from(root.to_str().unwrap().trim_start_matches(r"\\?\"));
    Fixture {
        home: root.join("home"),
        workspace: root.join("home/project"),
    }
}

/// The paths a patch names, when it parses.
fn apply_patch_targets(body: &str) -> Option<Vec<String>> {
    super::apply_patch_targets(body)
        .map(|targets| targets.into_iter().map(|target| target.path).collect())
}

fn patch(headers: &[&str]) -> String {
    let mut body = vec!["*** Begin Patch".to_owned()];
    for header in headers {
        body.push((*header).to_owned());
        if header.starts_with("*** Delete File: ") {
            continue;
        }
        if header.trim_start().starts_with("*** Add File: ") {
            body.push("+export const added = true;".to_owned());
        } else {
            body.push("@@".to_owned());
            body.push("-  retryLimit: 3,".to_owned());
            body.push("+  retryLimit: 5,".to_owned());
        }
    }
    body.push("*** End Patch".to_owned());
    body.join("\n")
}

pub(super) fn review(
    harness: &str,
    command: &str,
    fixture: &Fixture,
) -> guard_contracts::PreToolResultV1 {
    super::super::evaluate_pre_tool_envelope_with_context(
        harness,
        "PreToolUse",
        &serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "apply_patch",
            "tool_input": {"command": command},
        }),
        None,
        None,
        fixture.home.to_str(),
        fixture.workspace.to_str(),
    )
}

pub(super) fn proven(result: &guard_contracts::PreToolResultV1) -> bool {
    result.reason_code == "native_exact_safe_file_write" && result.minimum_action == "allow"
}

#[test]
fn plan_note_patches_check_every_header_and_keep_protected_names() {
    let f = fixture();
    let check = |paths: &[PathBuf], allowed: bool| {
        let mut input = String::new();
        let mut headers = Vec::new();
        for path in paths {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "draft\n").unwrap();
            input.push_str(&format!("[{}#A123]\nPUT 1.=1:\n+ready\n", path.display()));
            headers.push(format!("*** Update File: {}", path.display()));
        }
        let command = patch(&headers.iter().map(String::as_str).collect::<Vec<_>>());
        assert_eq!(proven(&review("codex", &command, &f)), allowed, "{paths:?}");
        let result = super::super::evaluate_pre_tool_envelope_with_context(
            "omp",
            "PreToolUse",
            &serde_json::json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "edit",
                "tool_input": {"input": input, "i": "Update status"},
            }),
            None,
            None,
            f.home.to_str(),
            f.workspace.to_str(),
        );
        assert_eq!(proven(&result), allowed, "{paths:?} {}", result.reason_code);
    };
    let note = f.home.join(".codex/plans/iteration/status.md");
    check(&[note.clone(), f.home.join(".claude/plans/draft.md")], true);
    for other in [
        ".codex/plans/iteration/AGENTS.md",
        ".codex/plans/_darcs/status.md",
        ".codex/plans/hooks/status.md",
        ".codex/plans/opencode.json/status.md",
        ".codex/plans/iteration/task.sh",
        ".codex/skills/iteration/status.md",
        "project/.codex/plans/status.md",
    ] {
        check(&[note.clone(), f.home.join(other)], false);
    }
}

#[test]
fn routine_workspace_update_is_proven() {
    let fixture = fixture();
    let absolute = format!(
        "*** Update File: {}",
        fixture.workspace.join("src/settings.ts").display()
    );
    for command in [
        patch(&["*** Update File: src/settings.ts"]),
        patch(&[absolute.as_str()]),
        patch(&[
            "*** Add File: src/new.ts",
            "*** Update File: src/settings.ts",
        ]),
    ] {
        let result = review("codex", &command, &fixture);
        assert!(proven(&result), "{command}: {result:?}");
        assert!(!result.action.sensitive_target);
    }
}

/// Lines of a patch go into files, so a `trap` or `alias` among them is not
/// text a shell runs later.
#[test]
fn a_patch_to_a_script_that_sets_a_trap_is_proven() {
    let fixture = fixture();
    let body = |header: &str, lines: &str| {
        format!("*** Begin Patch\n*** {header}\n{lines}\n*** End Patch")
    };
    let edits = [
        "@@\n trap 'rm -rf \"$tmp\"' EXIT\n-retryLimit: 3,\n+retryLimit: 5,",
        "@@\n alias ll='ls -l'\n-retryLimit: 3,\n+retryLimit: 5,",
        "@@\n-retryLimit: 3,\n+set -e; trap 'cat .git/config' EXIT",
    ];
    for lines in edits {
        let command = body("Update File: src/settings.ts", lines);
        assert!(proven(&review("codex", &command, &fixture)), "{command}");
        let command = body("Update File: .git/config", lines);
        assert!(!proven(&review("codex", &command, &fixture)), "{command}");
    }
    let added = body(
        "Add File: src/tidy.sh",
        "+tmp=$(mktemp -d); trap 'rm -rf \"$tmp\"' EXIT",
    );
    assert!(proven(&review("codex", &added, &fixture)), "{added}");
}

#[test]
fn protected_or_unbounded_targets_stay_unproven() {
    let fixture = fixture();
    let outside = format!(
        "*** Update File: {}",
        fixture
            .home
            .parent()
            .unwrap()
            .join("elsewhere.ts")
            .display()
    );
    for header in [
        "*** Update File: .env",
        "*** Update File: AGENTS.md",
        "*** Update File: .git/config",
        "*** Add File: .codex/config.toml",
        "*** Add File: .opencode/plugins/x.ts",
        "*** Add File: .zcode/settings.json",
        "*** Add File: .gemini/settings.json",
        "*** Update File: .mcp.json",
        "*** Add File: .github/copilot-instructions.md",
        "*** Add File: .husky/pre-commit",
        "*** Update File: ../outside.ts",
        outside.as_str(),
    ] {
        let command = patch(&["*** Update File: src/settings.ts", header]);
        assert!(!proven(&review("codex", &command, &fixture)), "{header}");
    }
}

#[test]
fn sibling_project_in_verified_home_matches_host_write_tools() {
    // Claude Code's Write and Oh My Pi's write already reach a sibling
    // project in the verified home; Codex's edit tool gets the same scope.
    let fixture = fixture();
    let sibling = fixture.home.join("other-project");
    std::fs::create_dir_all(sibling.join(".git")).unwrap();
    std::fs::create_dir_all(fixture.home.join("bin")).unwrap();
    std::fs::write(sibling.join("notes.md"), "Reviewed\n").unwrap();
    for path in ["notes.md", "added.md"] {
        let header = if path == "notes.md" { "Update" } else { "Add" };
        let command = patch(&[&format!(
            "*** {header} File: {}",
            sibling.join(path).display()
        )]);
        let result = review("codex", &command, &fixture);
        assert!(proven(&result), "{command}: {result:?}");
    }
    for target in [
        sibling.join("AGENTS.md"),
        sibling.join(".git/config"),
        sibling.join(".codex/config.toml"),
        fixture.home.join(".zshrc"),
        fixture.home.join(".ssh/config"),
        fixture.home.join("bin/tool"),
    ] {
        let command = patch(&[&format!("*** Add File: {}", target.display())]);
        assert!(!proven(&review("codex", &command, &fixture)), "{command}");
    }
    // Codex writes `~/notes.md` under cwd, not the home directory.
    for header in [
        "*** Add File: ~/notes.md",
        "*** Update File: ~/other-project/notes.md",
    ] {
        let command = patch(&[header]);
        assert!(!proven(&review("codex", &command, &fixture)), "{command}");
    }
}

#[test]
fn misplaced_moves_malformed_and_foreign_harness_patches_stay_unproven() {
    let fixture = fixture();
    let moved = "*** Begin Patch\n*** Update File: src/settings.ts\n@@\n-a\n+b\n*** Move to: src/other.ts\n*** End Patch";
    let unterminated = "*** Begin Patch\n*** Update File: src/settings.ts\n@@\n-a\n+b";
    let empty = "*** Begin Patch\n*** End Patch";
    let shell = "cat src/settings.ts";
    for command in [moved, unterminated, empty, shell] {
        assert!(!proven(&review("codex", command, &fixture)), "{command}");
    }
    let routine = patch(&["*** Update File: src/settings.ts"]);
    assert!(!proven(&review("claude-code", &routine, &fixture)));
}

#[test]
fn targets_parse_only_add_and_update_headers() {
    let crlf = "*** Begin Patch\r\n*** Add File: a.ts\r\n+x\r\n*** Update File: b.ts\r\n@@\r\n-a\r\n+b\r\n*** End of File\r\n*** End Patch\r\n";
    assert_eq!(
        apply_patch_targets(crlf),
        Some(vec!["a.ts".to_owned(), "b.ts".to_owned()])
    );
    assert_eq!(
        apply_patch_targets("*** Begin Patch\n*** Frobnicate: a\n*** End Patch"),
        None
    );
    assert_eq!(apply_patch_targets(&"x".repeat(600 * 1024)), None);
}

#[test]
fn padded_headers_cannot_hide_targets_from_the_proof() {
    // Codex trims lines before matching headers outside update hunks, so a
    // padded header after added content is a real hunk and must be seen.
    let fixture = fixture();
    for (hidden, surfaced) in [
        ("  *** Delete File: AGENTS.md", None),
        (" *** Environment ID: remote", None),
        (
            "\t*** Update File: ../../.ssh/authorized_keys",
            Some("../../.ssh/authorized_keys"),
        ),
        (
            "  *** Add File: .codex/config.toml",
            Some(".codex/config.toml"),
        ),
    ] {
        let body =
            format!("*** Begin Patch\n*** Add File: src/new.ts\n+x\n{hidden}\n+y\n*** End Patch");
        let expected = surfaced.map(|path| vec!["src/new.ts".to_owned(), path.to_owned()]);
        assert_eq!(apply_patch_targets(&body), expected, "{hidden}");
        assert!(!proven(&review("codex", &body, &fixture)), "{hidden}");
    }
    let padded = "*** Begin Patch\n*** Add File: a.ts\n+x\n   *** Update File: b.ts\n@@\n-a\n+b\n*** End Patch";
    assert_eq!(
        apply_patch_targets(padded),
        Some(vec!["a.ts".to_owned(), "b.ts".to_owned()])
    );
}

#[test]
fn only_codex_hunk_content_is_accepted_between_headers() {
    for body in [
        // Added files accept only `+` lines.
        "*** Begin Patch\n*** Add File: a.ts\nplain\n*** End Patch",
        // Update hunks accept context, `+`, `-`, `@@` and end-of-file lines.
        "*** Begin Patch\n*** Update File: a.ts\n*** Move to: b.ts\n@@\n-a\n+b\n*** End Patch",
        "*** Begin Patch\n*** Update File: a.ts\n@@\n-a\n+b\n*** Frobnicate\n*** End Patch",
        // Nothing but blank lines may follow the end marker.
        "*** Begin Patch\n*** Add File: a.ts\n+x\n*** End Patch\n*** Delete File: b.ts",
        "<<EOF\n*** Begin Patch\n*** Add File: a.ts\n+x\n*** End Patch\nEOF",
    ] {
        assert_eq!(apply_patch_targets(body), None, "{body}");
    }
    // Inside an update hunk Codex keeps leading space, so this is a context line.
    let context =
        "*** Begin Patch\n*** Update File: a.ts\n@@\n *** Delete File: b.ts\n-a\n+b\n*** End Patch";
    assert_eq!(apply_patch_targets(context), Some(vec!["a.ts".to_owned()]));
}

#[test]
fn patches_over_the_payload_string_bound_stay_unproven() {
    let filler = format!("+{}\n", "x".repeat(1024)).repeat(40);
    let body = format!("*** Begin Patch\n*** Add File: src/big.ts\n{filler}*** End Patch");
    assert!(body.len() > crate::MAX_COMMAND_BYTES);
    assert_eq!(apply_patch_targets(&body), None);
}

#[cfg(unix)]
#[test]
fn links_named_as_agent_instructions_stay_unproven() {
    let fixture = fixture();
    std::fs::create_dir_all(fixture.workspace.join("docs")).unwrap();
    std::fs::write(fixture.workspace.join("docs/rules.md"), "rules\n").unwrap();
    std::fs::create_dir_all(fixture.workspace.join("nested")).unwrap();
    std::os::unix::fs::symlink(
        "../docs/rules.md",
        fixture.workspace.join("nested/CLAUDE.md"),
    )
    .unwrap();
    std::os::unix::fs::symlink("docs", fixture.workspace.join(".cursor")).unwrap();
    let absolute = format!(
        "*** Update File: {}",
        fixture.workspace.join("nested/CLAUDE.md").display()
    );
    for header in [
        "*** Update File: nested/CLAUDE.md",
        absolute.as_str(),
        "*** Update File: .cursor/rules.md",
    ] {
        let command = patch(&[header]);
        assert!(!proven(&review("codex", &command, &fixture)), "{header}");
    }
    let routine = patch(&["*** Update File: docs/rules.md"]);
    assert!(proven(&review("codex", &routine, &fixture)));
}

#[test]
fn an_unproven_patch_over_ordinary_files_is_a_file_write_review() {
    let fixture = fixture();
    // The body is file content: a delete call in it is never read as a command.
    // Deleting a missing file is not proven, so the patch is reviewed.
    let body = "*** Begin Patch\n*** Delete File: src/gone.ts\n*** Add File: src/clean.mjs\n+import { spawnSync } from \"node:child_process\";\n+spawnSync(\"rm\", [\"-rf\", dir]);\n*** End Patch";
    let result = review("codex", body, &fixture);
    assert_eq!(result.minimum_action, "review", "{result:?}");
    assert_eq!(result.reason_code, "native_file_write_review");
    // So is a rename onto a file that is already there.
    std::fs::write(fixture.workspace.join("src/other.ts"), "kept\n").unwrap();
    let moved = "*** Begin Patch\n*** Update File: src/settings.ts\n*** Move to: src/other.ts\n@@\n-a\n+b\n*** End Patch";
    let result = review("codex", moved, &fixture);
    assert_eq!(result.reason_code, "native_file_write_review", "{result:?}");
}

#[test]
fn deleting_one_workspace_file_is_proven() {
    let fixture = fixture();
    let absolute = format!(
        "*** Delete File: {}",
        fixture.workspace.join("src/settings.ts").display()
    );
    for command in [
        patch(&["*** Delete File: src/settings.ts"]),
        patch(&[absolute.as_str()]),
        // Codex rewrites a file by deleting it and adding it again.
        patch(&[
            "*** Delete File: src/settings.ts",
            "*** Add File: src/settings.ts",
        ]),
    ] {
        let result = review("codex", &command, &fixture);
        assert!(proven(&result), "{command}: {result:?}");
    }
    assert_eq!(
        super::apply_patch_targets(&patch(&["*** Delete File: src/settings.ts"])),
        Some(vec![PatchTarget {
            path: "src/settings.ts".to_owned(),
            deleted: true,
        }])
    );
}

#[test]
fn deletes_of_protected_outside_or_missing_files_stay_unproven() {
    let fixture = fixture();
    let sibling = fixture.home.join("other-project/notes.md");
    std::fs::create_dir_all(sibling.parent().unwrap()).unwrap();
    std::fs::write(&sibling, "notes\n").unwrap();
    std::fs::create_dir_all(fixture.workspace.join(".codex")).unwrap();
    std::fs::write(fixture.workspace.join(".codex/config.toml"), "a = 1\n").unwrap();
    let outside = format!("*** Delete File: {}", sibling.display());
    for header in [
        "*** Delete File: .env",
        "*** Delete File: AGENTS.md",
        "*** Delete File: .git/config",
        "*** Delete File: .codex/config.toml",
        "*** Delete File: src",
        "*** Delete File: src/missing.ts",
        "*** Delete File: ../other-project/notes.md",
        "*** Delete File: ~/other-project/notes.md",
        outside.as_str(),
    ] {
        let alone = patch(&[header]);
        assert!(!proven(&review("codex", &alone, &fixture)), "{header}");
        let mixed = patch(&["*** Update File: src/settings.ts", header]);
        assert!(!proven(&review("codex", &mixed, &fixture)), "{header}");
    }
    // A delete has no body, so a line after it is not a patch Codex accepts.
    assert_eq!(
        apply_patch_targets("*** Begin Patch\n*** Delete File: src/settings.ts\n+x\n*** End Patch"),
        None
    );
}

#[cfg(unix)]
#[test]
fn deletes_through_links_stay_unproven() {
    let fixture = fixture();
    let sibling = fixture.home.join("other-project");
    std::fs::create_dir_all(&sibling).unwrap();
    std::fs::write(sibling.join("notes.md"), "notes\n").unwrap();
    std::os::unix::fs::symlink(&sibling, fixture.workspace.join("linked")).unwrap();
    std::os::unix::fs::symlink("settings.ts", fixture.workspace.join("src/alias.ts")).unwrap();
    for header in [
        "*** Delete File: linked/notes.md",
        "*** Delete File: src/alias.ts",
    ] {
        let command = patch(&[header]);
        assert!(!proven(&review("codex", &command, &fixture)), "{header}");
    }
}

#[test]
fn a_patch_header_spells_a_route_file_literally() {
    let fixture = fixture();
    for name in ["src/[id]/page.tsx", "src/$postId.tsx", "src/files.$.tsx"] {
        let path = fixture.workspace.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        for header in ["Add", "Update", "Delete"] {
            if header == "Update" {
                std::fs::write(&path, "retryLimit: 3,\n").unwrap();
            }
            let command = patch(&[&format!("*** {header} File: {name}")]);
            assert!(
                proven(&review("codex", &command, &fixture)),
                "{header} {name}"
            );
        }
    }
    std::fs::write(fixture.workspace.join("src/[id]/.env"), "A=1\n").unwrap();
    for name in [
        "src/[id]/.env",
        "src/[id]/AGENTS.md",
        "src/[id]/../settings.ts",
        "../[id]/page.tsx",
        "src/settings.ts::$DATA",
        "src/*.ts",
    ] {
        let command = patch(&[&format!("*** Update File: {name}")]);
        assert!(!proven(&review("codex", &command, &fixture)), "{name}");
    }
}
