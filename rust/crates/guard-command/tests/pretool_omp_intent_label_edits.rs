#![cfg(any(unix, windows))]

//! Oh My Pi 19 labels each tool call with a short intent string `i`. The
//! label never reaches the tool, so an `edit` that carries it must keep the
//! proof the same edit gets without it.

use serde_json::json;

use crate::git_helper_fixture as fixture;
use fixture::evaluate_pre_tool_envelope_with_context;

fn patch(sections: &[&str]) -> String {
    format!("*** Begin Patch\n{}*** End Patch\n", sections.concat())
}

#[test]
fn intent_labelled_edits_keep_the_file_write_proof() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/omp-hashline-fixtures")
        .join(format!(
            "intent-{}-{}",
            std::process::id(),
            crate::unique_nanos::unique_nanos()
        ));
    std::fs::create_dir_all(&root).unwrap();
    let _cleanup = fixture::FixtureCleanup(root.clone());
    let home = fixture::canonical_spelling(&root);
    let workspace = home.join("project");
    std::fs::create_dir_all(workspace.join("src")).unwrap();
    std::fs::create_dir_all(workspace.join(".git")).unwrap();
    std::fs::write(workspace.join("src/a.ts"), "export const a = 1;\n").unwrap();
    std::fs::write(workspace.join("src/b.ts"), "export const b = 2;\n").unwrap();
    std::fs::write(workspace.join(".env"), "TOKEN=synthetic\n").unwrap();
    let put_a = "[src/a.ts#0AC4]\nPUT 1.=1:\n+export const a = 3;\n";
    let put_b = "[src/b.ts#1B2C]\nPUT <1:\n+import { a } from './a';\n";

    let evaluate = |tool_input: serde_json::Value| {
        let result = evaluate_pre_tool_envelope_with_context(
            "omp",
            "PreToolUse",
            &json!({"tool_name": "edit", "tool_input": tool_input}),
            None,
            None,
            home.to_str(),
            workspace.to_str(),
        );
        (result.minimum_action, result.reason_code)
    };
    let allowed = (
        "allow".to_owned(),
        "native_exact_safe_file_write".to_owned(),
    );
    let label = "Wire the new export into the index";
    for input in [
        json!({"input": patch(&[put_a]), "i": label}),
        json!({"input": patch(&[put_a, put_b]), "i": label}),
        json!({"input": patch(&["[src/new.ts]\nPUT >$:\n+export {};\n"]), "i": label}),
        json!({"input": patch(&["[~/project/src/a.ts#0AC4]\nCUT 1.=1\n"]), "i": label}),
        json!({"input": patch(&[put_a]), "i": label, "path": "src/a.ts", "paths": ["src/a.ts"]}),
        json!({"input": patch(&[put_a, put_b]), "i": "", "paths": ["src/a.ts", "src/b.ts"]}),
    ] {
        assert_eq!(evaluate(input.clone()), allowed, "{input}");
    }
    // A headerless edit Oh My Pi refuses keeps its no-file answer.
    assert_eq!(
        evaluate(json!({"input": "node --test", "i": label})).1,
        "native_omp_edit_without_header"
    );
    // The label is set aside only as a string. Any other value, or a key
    // beside it that is not modeled, still goes to review, and a protected
    // target keeps its own decision.
    for input in [
        json!({"input": patch(&[put_a]), "i": 7}),
        json!({"input": patch(&[put_a]), "i": {"path": ".env"}}),
        json!({"input": patch(&[put_a]), "i": label, "edits": []}),
        json!({"input": patch(&[put_a]), "i": label, "path": "src/b.ts"}),
        json!({"input": patch(&["[.env#0AC4]\nPUT >$:\n+EXTRA=1\n"]), "i": label}),
    ] {
        assert_ne!(evaluate(input.clone()), allowed, "{input}");
    }
}
