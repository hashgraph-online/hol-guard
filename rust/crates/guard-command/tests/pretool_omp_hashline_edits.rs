#![cfg(any(unix, windows))]

use serde_json::json;

use crate::git_helper_fixture as fixture;
use fixture::evaluate_pre_tool_envelope_with_context;

fn patch(sections: &[&str]) -> String {
    format!("*** Begin Patch\n{}*** End Patch\n", sections.concat())
}

#[test]
fn oh_my_pi_hashline_edits_get_the_file_write_proof() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/omp-hashline-fixtures")
        .join(format!(
            "case-{}-{}",
            std::process::id(),
            crate::unique_nanos::unique_nanos()
        ));
    std::fs::create_dir_all(&root).unwrap();
    let _cleanup = fixture::FixtureCleanup(root.clone());
    let home = fixture::canonical_spelling(&root);
    let workspace = home.join("project");
    let sibling = home.join("project-fix");
    for directory in [&workspace, &sibling] {
        std::fs::create_dir_all(directory.join("src")).unwrap();
        std::fs::create_dir_all(directory.join(".git")).unwrap();
        std::fs::write(directory.join("src/a.ts"), "export const a = 1;\n").unwrap();
    }
    std::fs::write(workspace.join("src/b.ts"), "export const b = 2;\n").unwrap();
    std::fs::write(
        workspace.join("package.json"),
        "{\n  \"scripts\": {\n    \"test\": \"echo none\"\n  }\n}\n",
    )
    .unwrap();
    std::fs::write(workspace.join(".env"), "TOKEN=synthetic\n").unwrap();
    std::fs::write(workspace.join("AGENTS.md"), "rules\n").unwrap();
    std::fs::write(workspace.join(".git/config"), "[core]\n").unwrap();
    std::fs::write(home.join(".zshrc"), "export PATH\n").unwrap();
    let in_sibling = format!(
        "[{}#0AC4]\nPUT 1.=1:\n+export const a = 3;\n",
        sibling.join("src/a.ts").display()
    );
    let absolute = format!(
        "[{}#0AC4]\nPUT >$:\n+// end\n",
        workspace.join("src/a.ts").display()
    );
    let put_a = "[src/a.ts#0AC4]\nPUT 1.=1:\n+export const a = 3;\n";
    let put_b = "[src/b.ts#1B2C]\nPUT <1:\n+import { a } from './a';\n";
    let missing = "[project-fix-typo/src/a.ts#0AC4]\nPUT 1.=1:\n+x\n";

    let evaluate = |harness: &str, input: &str| {
        evaluate_pre_tool_envelope_with_context(
            harness,
            "PreToolUse",
            &json!({"tool_name": "edit", "tool_input": {"input": input}}),
            None,
            None,
            home.to_str(),
            workspace.to_str(),
        )
    };
    for input in [
        patch(&[put_a]),
        patch(&[put_a, put_b]),
        patch(&[&absolute]),
        patch(&[&in_sibling, put_b]),
        patch(&["[src/new.ts]\nPUT >$:\n+export {};\n"]),
        // Oh My Pi opens a leading `~/` under the home folder.
        patch(&["[~/project/src/a.ts#0AC4]\nPUT >$:\n+// end\n", put_b]),
        patch(&["[ ~/project-fix/src/a.ts#0AC4]\nPUT 1.=1:\n+export const a = 3;\n"]),
        patch(&[
            "[src/a.ts#0AC4]\nCUT 1.=1 @line\n",
            "[src/b.ts#1B2C]\nPUT >$ @line\n",
        ]),
        // Oh My Pi keeps a row without the `+` under a `PUT` as body text,
        // in the session folder and in a sibling clone alike.
        patch(&["[src/a.ts#0AC4]\nPUT 1.=1:\nexport const a = 3;\n  return a;\n\n"]),
        patch(&[&format!(
            "[{}#0AC4]\nPUT 1.=1:\nexport const a = 3;\n",
            sibling.join("src/a.ts").display()
        )]),
        patch(&["[src/a.ts#0AC4]\nPUT >$:\n+// end\nexport const b = 4;\n"]),
        // Unified-diff `-old` rows under a `PUT` are body, not operations.
        patch(&["[src/a.ts#0AC4]\nPUT 1.=1:\n-export const a = 1;\n+export const a = 3;\n"]),
        patch(&["[package.json#0AC4]\nPUT 3.=3:\n-    \"test\": \"echo none\"\n+    \"test\": \"node --test\"\n"]),
    ] {
        let result = evaluate("omp", &input);
        assert_eq!(
            (result.minimum_action.as_str(), result.reason_code.as_str()),
            ("allow", "native_exact_safe_file_write"),
            "{input}"
        );
    }
    // A file that does not exist cannot be edited; the agent fixes the path.
    for input in [
        patch(&[missing]),
        patch(&[put_a, missing]),
        patch(&["[~/project-typo/src/a.ts#0AC4]\nPUT 1.=1:\n+x\n"]),
    ] {
        let result = evaluate("omp", &input);
        assert_eq!(
            (result.minimum_action.as_str(), result.reason_code.as_str()),
            ("block", "native_missing_path"),
            "{input}"
        );
    }
    // The reason names the missing path, and says where a relative one is
    // read from.
    let result = evaluate("omp", &patch(&[put_a, missing]));
    assert!(
        result
            .reason
            .contains("`project-fix-typo/src/a.ts` does not exist. A relative path is read from the session folder"),
        "{}",
        result.reason
    );
    let result = evaluate(
        "omp",
        &patch(&["[~/project-typo/src/a.ts#0AC4]\nPUT 1.=1:\n+x\n"]),
    );
    assert!(
        result
            .reason
            .contains("`~/project-typo/src/a.ts` does not exist. Check the path"),
        "{}",
        result.reason
    );
    for input in [
        patch(&["[.env#0AC4]\nPUT 1.=1:\n+TOKEN=changed\n"]),
        patch(&[put_a, "[.env#0AC4]\nPUT >$:\n+EXTRA=1\n"]),
        patch(&["[missing/.env#0AC4]\nPUT >$:\n+TOKEN=x\n"]),
        patch(&["[AGENTS.md#0AC4]\nPUT >$:\n+more rules\n"]),
        patch(&["[.git/config#0AC4]\nPUT >$:\n+[alias]\n"]),
        patch(&["[.git/hooks/pre-commit]\nPUT >$:\n+exit 0\n"]),
        patch(&["[src/a.ts#0AC4]\nREM\n"]),
        // A bare row never turns an operation, a header or a protected file
        // into text.
        patch(&["[src/a.ts#0AC4]\nPUT 1.=1:\nREM\n"]),
        patch(&["[src/a.ts#0AC4]\nPUT 1.=1:\nexport const a = 3;\n[.env#0AC4]\nTOKEN=changed\n"]),
        patch(&["[src/a.ts#0AC4]\nPUT 1.=1:\n  [~/.zshrc#0AC4]\nexport X=1\n"]),
        patch(&["[.env#0AC4]\nPUT 1.=1:\nTOKEN=changed\n"]),
        patch(&["[AGENTS.md#0AC4]\nPUT >$:\nmore rules\n"]),
        patch(&["[~/.zshrc#0AC4]\nPUT >$:\nexport X=1\n"]),
        patch(&["[src/a.ts#0AC4]\nexport const a = 3;\n"]),
        patch(&["[src/a.ts#0AC4]\nMV ../outside.ts\n"]),
        patch(&["[~/.zshrc#0AC4]\nPUT >$:\n+export X=1\n"]),
        patch(&["[~/.ssh/config]\nPUT >$:\n+Host *\n"]),
        patch(&["[~/project/.env#0AC4]\nPUT >$:\n+EXTRA=1\n"]),
        patch(&["[~/project/AGENTS.md#0AC4]\nPUT >$:\n+more rules\n"]),
        // No session directory proof, including mixed workspace edits.
        patch(&["[local://checks.md#0063]\nPUT 1.=1:\n+- [x] tests\n"]),
        patch(&["[local://plans/next.md]\nPUT >$:\n+step\n", put_a]),
        patch(&["[local://../outside.md#0AC4]\nPUT >$:\n+x\n"]),
        patch(&["[local://.hidden.md#0AC4]\nPUT >$:\n+x\n"]),
        patch(&["[local://checks.md#0063]\nPUT 1.=1:\n+x\n[.env#0AC4]\nPUT >$:\n+EXTRA=1\n"]),
        "*** Begin Patch\n*** Update File: src/a.ts\n@@\n-export const a = 1;\n+export const a = 3;\n*** End Patch\n".to_owned(),
    ] {
        let result = evaluate("omp", &input);
        assert_eq!(result.minimum_action, "review", "{input}: {result:?}");
    }
    // A header with a bad tag names no file Guard can prove. The edit keeps
    // its review, so a person can still approve it, and the reason tells the
    // agent how to write a header Guard can prove.
    let input = patch(&[put_a, "[src/a.ts#NOPE]\nPUT 1.=1:\n+x\n"]);
    let result = evaluate("omp", &input);
    assert_eq!(
        (result.minimum_action.as_str(), result.reason_code.as_str()),
        ("review", "native_file_write_review"),
        "{input}"
    );
    assert!(
        result.reason.contains("`[src/a.ts#NOPE]`") && result.reason.contains("[src/app.py#1A2B]"),
        "{}",
        result.reason
    );
    // Oh My Pi reads these headers as tagged paths to files that do not
    // exist, so the edit cannot apply. Guard stops it at once and shows the
    // agent the header it can prove, instead of holding it for review. The
    // first is an edit a model sent with its reasoning leaked into the header.
    for (input, shown) in [
        (
            patch(&["[tool/analysis code] JSImport to=functions.edit commentary  { \"input\": \"[src/a.ts#D5E8]\nPUT 1.=1:\n+x\n"]),
            "`[tool/analysis code] JSImport",
        ),
        (
            patch(&["[FILE: src/a.ts#0AC4]\nPUT 1.=1:\n+x\n"]),
            "`[FILE: src/a.ts#0AC4]`",
        ),
        // Oh My Pi unquotes before it drops the noise, so it opens a file
        // whose name keeps the quotes.
        (
            patch(&["[*** Update File: \"src/a.ts\"#0AC4]\nPUT 1.=1:\n+x\n"]),
            "`[*** Update File: \"src/a.ts\"#0AC4]`",
        ),
    ] {
        let result = evaluate("omp", &input);
        assert_eq!(
            (result.minimum_action.as_str(), result.reason_code.as_str()),
            ("block", "native_missing_path"),
            "{input}"
        );
        assert!(
            result.reason.contains(shown) && result.reason.contains("[src/app.py#1A2B]"),
            "{}",
            result.reason
        );
    }
    // Oh My Pi 18.8 and later unwrap bracketed patch markers and drop
    // `***`/`Update File:` noise before opening the path, so these edit
    // src/a.ts and get the same proof as the plain header. The first two
    // are headers models sent in benchmark sessions.
    for input in [
        patch(&["[*** Update File: src/a.ts#0AC4]\nPUT 1.=1:\n+x\n"]),
        "*** Begin Patch\n[*** Begin Patch [src/a.ts#0AC4]\nPUT 1.=1:\n+x\n*** End Patch\n"
            .to_owned(),
        patch(&["[*** Begin Patch] [src/a.ts#0AC4]\nPUT 1.=1:\n+x\n"]),
        format!("[*** Begin Patch]\n{put_a}"),
    ] {
        let result = evaluate("omp", &input);
        assert_eq!(result.minimum_action, "allow", "{input} {result:?}");
    }
    // Unwrapping keeps the protected-path checks: the header below names
    // `.git/hooks/pre-commit` once the marker is gone.
    for input in [
        patch(&["[*** Abort [.git/hooks/pre-commit#0AC4]\nPUT >$:\n+x\n"]),
        patch(&["[*** Update File: .env#0AC4]\nPUT >$:\n+EXTRA=1\n"]),
    ] {
        let result = evaluate("omp", &input);
        assert_ne!(result.minimum_action, "allow", "{input} {result:?}");
    }
    // Oh My Pi resolves `..` before it opens a path, so these may apply even
    // though `ghost` does not exist. They keep their review rather than
    // being stopped as a missing file.
    for input in [
        patch(&["[*** Update File: ghost/../src/a.ts#0AC4]\nPUT 1.=1:\n+x\n"]),
        patch(&["[ghost/../src/a.ts#0AC4]\nPUT 1.=1:\n+x\n"]),
    ] {
        let result = evaluate("omp", &input);
        // Windows drops `ghost/..` before it opens a path too, so the file the
        // check sees is the one Oh My Pi writes.
        let expected = if cfg!(windows) { "allow" } else { "review" };
        assert_eq!(result.minimum_action, expected, "{input} {result:?}");
    }
    // Only Oh My Pi's edit tool takes a hashline patch.
    let result = evaluate("claude-code", &patch(&[put_a]));
    assert_ne!(result.minimum_action, "allow", "{result:?}");
}

#[test]
fn oh_my_pi_header_copies_keep_the_file_write_proof() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/omp-hashline-fixtures")
        .join(format!(
            "derived-{}-{}",
            std::process::id(),
            crate::unique_nanos::unique_nanos()
        ));
    std::fs::create_dir_all(&root).unwrap();
    let _cleanup = fixture::FixtureCleanup(root.clone());
    let workspace = fixture::canonical_spelling(&root).join("project");
    std::fs::create_dir_all(workspace.join("src")).unwrap();
    std::fs::create_dir_all(workspace.join(".git")).unwrap();
    std::fs::write(workspace.join("src/a.ts"), "export const a = 1;\n").unwrap();
    std::fs::write(workspace.join("src/b.ts"), "export const b = 2;\n").unwrap();
    std::fs::write(workspace.join(".env"), "TOKEN=synthetic\n").unwrap();
    let put_a = "[src/a.ts#0AC4]\nPUT 1.=1:\n+export const a = 3;\n";
    let put_b = "[src/b.ts#1B2C]\nPUT <1:\n+import { a } from './a';\n";
    let missing = "[project-typo/src/a.ts#0AC4]\nPUT 1.=1:\n+x\n";

    let evaluate = |tool_input: serde_json::Value| {
        let result = evaluate_pre_tool_envelope_with_context(
            "omp",
            "PreToolUse",
            &json!({"tool_name": "edit", "tool_input": tool_input}),
            None,
            None,
            root.to_str(),
            workspace.to_str(),
        );
        (result.minimum_action, result.reason_code)
    };
    let allowed = (
        "allow".to_owned(),
        "native_exact_safe_file_write".to_owned(),
    );
    // Oh My Pi 18.8 copies one header into `path` and `paths`, and several
    // headers, repeats included, into `paths` alone.
    assert_eq!(
        evaluate(json!({"input": patch(&[put_a]), "path": "src/a.ts", "paths": ["src/a.ts"]})),
        allowed
    );
    assert_eq!(
        evaluate(json!({"input": patch(&[put_a, put_b]), "paths": ["src/a.ts", "src/b.ts"]})),
        allowed
    );
    assert_eq!(
        evaluate(json!({
            "input": patch(&[put_a, put_b, put_a]),
            "paths": ["src/a.ts", "src/b.ts", "src/a.ts"],
        })),
        allowed
    );
    // A wrong path still says it is missing, so the agent fixes it.
    assert_eq!(
        evaluate(json!({
            "input": patch(&[missing]),
            "path": "project-typo/src/a.ts",
            "paths": ["project-typo/src/a.ts"],
        })),
        ("block".to_owned(), "native_missing_path".to_owned())
    );
    // Oh My Pi trims the header before it cuts the tag, so a space before
    // `#` stays in its copy. The header still names the trimmed file.
    assert_eq!(
        evaluate(json!({
            "input": patch(&["[src/a.ts #0AC4]\nPUT 1.=1:\n+export const a = 3;\n"]),
            "path": "src/a.ts ",
            "paths": ["src/a.ts "],
        })),
        allowed
    );
    assert_eq!(
        evaluate(json!({
            "input": patch(&["[REQUEST #94FA]\nPUT 1.=1:\n+x\n"]),
            "path": "REQUEST ",
            "paths": ["REQUEST "],
        })),
        ("block".to_owned(), "native_missing_path".to_owned())
    );
    // Oh My Pi copies the path it will open, so a decorated header comes
    // with the plain path and keeps the proof. A raw copy of the decorated
    // header is not what Oh My Pi sends and keeps the review.
    for (copy, want) in [
        ("src/a.ts", "allow"),
        ("*** Update File: src/a.ts", "review"),
    ] {
        let result = evaluate_pre_tool_envelope_with_context(
            "omp",
            "PreToolUse",
            &json!({"tool_name": "edit", "tool_input": {
                "input": patch(&["[*** Update File: src/a.ts#0AC4]\nPUT 1.=1:\n+x\n"]),
                "path": copy,
                "paths": [copy],
            }}),
            None,
            None,
            root.to_str(),
            workspace.to_str(),
        );
        assert_eq!(result.minimum_action, want, "{copy}: {result:?}");
    }
    // Fields that are not an exact copy of the headers keep the review.
    for tool_input in [
        json!({"input": patch(&[put_a]), "path": ".env", "paths": ["src/a.ts"]}),
        json!({"input": patch(&[put_a]), "path": "src/a.ts", "paths": [".env"]}),
        json!({"input": patch(&["[.env#0AC4]\nPUT >$:\n+EXTRA=1\n"]), "paths": ["src/a.ts"]}),
        json!({"input": patch(&["[.env#0AC4]\nPUT >$:\n+EXTRA=1\n"]), "path": "src/a.ts"}),
        json!({"input": patch(&[put_a, put_b]), "paths": ["src/b.ts", "src/a.ts"]}),
        json!({"input": patch(&[put_a, put_b]), "paths": ["src/a.ts", "src/b.ts", ".env"]}),
        json!({"input": patch(&[put_a, put_b]), "path": "src/a.ts", "paths": ["src/a.ts", "src/b.ts"]}),
        json!({"input": patch(&[put_a]), "path": "src/a.ts", "paths": ["src/a.ts"], "mode": "x"}),
        json!({"input": patch(&["[.env#0AC4]\nPUT >$:\n+EXTRA=1\n"]), "path": ".env", "paths": [".env"]}),
    ] {
        assert_ne!(evaluate(tool_input.clone()), allowed, "{tool_input}");
    }
}

#[test]
fn todo_updates_sent_to_edit_name_no_file() {
    let home = std::env::temp_dir();
    let evaluate = |input: serde_json::Value| {
        evaluate_pre_tool_envelope_with_context(
            "omp",
            "PreToolUse",
            &json!({"tool_name": "edit", "tool_input": input}),
            None,
            None,
            home.to_str(),
            home.to_str(),
        )
    };
    let todo = evaluate(json!({
        "input": "done", "phase": "Implement game", "task": "Build canvas gameplay"
    }));
    assert_eq!(todo.minimum_action, "allow");
    assert_eq!(todo.reason_code, "native_omp_edit_without_target");
    for input in [
        json!({"input": "[game.js#250F]\nPUT 1.=1:\n+x\n", "phase": "Implement game"}),
        json!({"input": "*** Begin Patch\n*** Update File: game.js\n+x\n*** End Patch", "task": "t"}),
        json!({"input": "done", "phase": "p", "path": "game.js"}),
        json!({"input": "done\n+x", "phase": "p"}),
        json!({"input": "done", "phase": "p", "edits": []}),
        json!({"input": "done"}),
        json!({"input": "game.js", "task": "t"}),
    ] {
        assert_ne!(
            evaluate(input.clone()).reason_code,
            "native_omp_edit_without_target",
            "{input}"
        );
    }
}

#[test]
fn edits_without_a_file_header_name_no_file() {
    let home = std::env::temp_dir();
    let evaluate = |input: serde_json::Value| {
        evaluate_pre_tool_envelope_with_context(
            "omp",
            "PreToolUse",
            &json!({"tool_name": "edit", "tool_input": input}),
            None,
            None,
            home.to_str(),
            home.to_str(),
        )
    };
    // Calls a model meant for read and bash; Oh My Pi refused both.
    for input in [
        json!({"input": "test/game.test.js"}),
        json!({"input": "node --test", "timeout": 120}),
        json!({"input": "done"}),
        json!({"input": "~/.ssh/id_ed25519"}),
    ] {
        let result = evaluate(input.clone());
        assert_eq!(result.minimum_action, "allow", "{input}");
        assert_eq!(
            result.reason_code, "native_omp_edit_without_header",
            "{input}"
        );
    }
    for input in [
        json!({"input": "[.env#0AC4]\nPUT >$:\n+EXTRA=1\n"}),
        json!({"input": "[.env]"}),
        json!({"input": "*** Begin Patch\n*** Add File: .env\n+X=1\n*** End Patch"}),
        json!({"input": "*** Edit File: .env"}),
        json!({"input": "\u{b6}.env"}),
        json!({"input": "game.js\n+x"}),
        json!({"input": "game.js", "path": "game.js"}),
        json!({"input": "game.js", "timeout": "120"}),
        json!({"input": "game.js", "edits": []}),
        json!({"input": 7}),
    ] {
        assert_ne!(
            evaluate(input.clone()).reason_code,
            "native_omp_edit_without_header",
            "{input}"
        );
    }
}

// Edits Oh My Pi models sent with a tool error or their reasoning in place
// of the first header. Oh My Pi rejects each without writing, so Guard
// blocks it with how to write the header instead of asking for approval.
#[test]
fn edits_whose_first_header_cannot_be_read_are_blocked() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/omp-hashline-fixtures")
        .join(format!(
            "unreadable-{}-{}",
            std::process::id(),
            crate::unique_nanos::unique_nanos()
        ));
    std::fs::create_dir_all(&root).unwrap();
    let _cleanup = fixture::FixtureCleanup(root.clone());
    let workspace = fixture::canonical_spelling(&root).join("project");
    std::fs::create_dir_all(workspace.join("src")).unwrap();
    std::fs::create_dir_all(workspace.join(".git")).unwrap();
    std::fs::write(workspace.join("src/a.py"), "a = 1\n").unwrap();
    let evaluate = |input: &str| {
        evaluate_pre_tool_envelope_with_context(
            "omp",
            "PreToolUse",
            &json!({"tool_name": "edit", "tool_input": {"input": input}}),
            None,
            None,
            root.to_str(),
            workspace.to_str(),
        )
    };
    for header in [
        "[assistant/analysis code] *** Begin Patch [tool_error] Invalid input: expected header line, got: '[src/a.py#D7FC]",
        "[{\"?\":\"\"}*** End Patch?]We need proper tool syntax. [path#8A65]",
        "[tool_error] Tool input must be provided as a plain string, not JSON.",
        "[{\"path\":\"src/a.py\",\"line_start\":1,\"content\":\"a = 2\"}] then write it",
    ] {
        let result = evaluate(&patch(&[&format!("{header}\nPUT 1.=1:\n+a = 2\n")]));
        assert_eq!(
            (result.minimum_action.as_str(), result.reason_code.as_str()),
            ("block", "native_omp_edit_header_unreadable"),
            "{header}"
        );
        assert!(result.reason.contains("[src/app.py#1A2B]"), "{}", result.reason);
    }
    let fine = evaluate(&patch(&["[src/a.py#0AC4]\nPUT 1.=1:\n+a = 2\n"]));
    assert_eq!(fine.minimum_action, "allow", "{}", fine.reason_code);
}
