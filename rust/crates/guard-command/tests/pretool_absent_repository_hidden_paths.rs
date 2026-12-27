#![cfg(unix)]

//! Probing for a hidden folder of a repository by its full path.
//!
//! Agents check for build output before reading it, as
//! `ls ~/work/app/.next/tsconfig.tsbuildinfo 2>/dev/null` does before the
//! first build. When `.next` was not there yet, the probe went to review if
//! it spelled the full path, while the same probe spelled from inside the
//! checkout (`ls .next/tsconfig.tsbuildinfo`) was allowed. The missing path
//! prints `No such file or directory` and nothing else, so it now gets the
//! screens a listing of the same path would get if it existed: a repository
//! work tree below home, and no agent state, credential store or environment
//! file among the names.

use guard_command::pretool::evaluate_pre_tool_envelope_with_context;
use serde_json::json;

#[test]
fn a_missing_hidden_build_folder_named_by_its_full_path_is_allowed() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/absent-repository-hidden-fixtures")
        .join(format!("fixture-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for directory in [
        "work/app/.git",
        "work/app/src",
        "work/sib/.git",
        "work/plain",
    ] {
        std::fs::create_dir_all(root.join(directory)).unwrap();
    }
    let root = std::fs::canonicalize(&root).unwrap();
    std::fs::write(root.join("work/app/src/one.txt"), "ordinary fixture\n").unwrap();
    // A link in the existing prefix that leaves the repository is screened
    // where it leads, not where it is spelled.
    std::os::unix::fs::symlink(root.join("work/plain"), root.join("work/app/out")).unwrap();
    std::os::unix::fs::symlink(&root, root.join("work/app/up")).unwrap();
    let home = root.to_str().unwrap();
    let app = root.join("work/app");
    let app = app.to_str().unwrap();
    let sib = root.join("work/sib");
    let sib = sib.to_str().unwrap();
    let plain = root.join("work/plain");
    let plain = plain.to_str().unwrap();
    for harness in ["omp", "claude-code", "codex"] {
        for (command, allowed) in [
            ("ls .next/tsconfig.tsbuildinfo".to_owned(), true),
            (
                format!("ls {app}/.next/tsconfig.tsbuildinfo 2>/dev/null"),
                true,
            ),
            ("ls ~/work/app/.next/tsconfig.tsbuildinfo".to_owned(), true),
            (format!("ls -la {app}/.turbo"), true),
            (format!("ls {app}/src/.svelte-kit/output"), true),
            (format!("ls {sib}/.next/BUILD_ID"), true),
            // Agent state, credential stores and environment files keep the
            // review a listing of them gets.
            (format!("ls {app}/.agents/notes"), false),
            (format!("ls {app}/.aws/config"), false),
            (format!("ls {app}/.env.local"), false),
            (format!("ls {app}/.next/.env.production"), false),
            // A missing hidden directory that is not build output, or a
            // package's own dot folder, stays reviewed: the probe would walk
            // into a tool's private tree.
            (format!("ls {app}/.cache/build"), false),
            (format!("ls {app}/node_modules/.husky"), false),
            // Outside a repository the hidden name keeps its review.
            (format!("ls {plain}/.next/BUILD_ID"), false),
            (format!("ls {app}/out/.next/BUILD_ID"), false),
            (format!("ls {app}/up/.toolstate/x"), false),
        ] {
            let result = evaluate_pre_tool_envelope_with_context(
                harness,
                "PreToolUse",
                &json!({"tool_name":"bash", "tool_input":{"command":command}}),
                None,
                None,
                Some(home),
                Some(app),
            );
            assert_eq!(
                result.minimum_action == "allow",
                allowed,
                "{harness}: {command} => {} / {}",
                result.minimum_action,
                result.reason_code
            );
        }
    }
    let _ = std::fs::remove_dir_all(&root);
}

/// Agents check for a notes or scratch file before writing it, as
/// `ls -a ~/work/sib/.release-notes.txt 2>&1` does, often in a checkout beside
/// the one they work in. A listing of that hidden file, had it been there,
/// is allowed, so whether it is there was never held back: the missing name
/// now gets the screens that listing gets when it is a note or scratch
/// document. A hidden name with no document extension, login files,
/// credential stores, environment files and tool directories keep their
/// review, and so does a hidden name outside a repository or below a hidden
/// directory that is not build output.
#[test]
fn a_missing_hidden_file_in_a_repository_lists_like_a_present_one() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/absent-repository-hidden-fixtures")
        .join(format!("leaf-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for directory in [
        "work/app/.git",
        "work/sib/.git",
        "work/sib/src",
        "work/sib/node_modules",
        "work/plain",
    ] {
        std::fs::create_dir_all(root.join(directory)).unwrap();
    }
    let root = std::fs::canonicalize(&root).unwrap();
    std::fs::write(root.join("work/sib/.present-notes.txt"), "notes\n").unwrap();
    let home = root.to_str().unwrap();
    let app = root.join("work/app");
    let app = app.to_str().unwrap();
    let sib = root.join("work/sib");
    let sib = sib.to_str().unwrap();
    let plain = root.join("work/plain");
    let plain = plain.to_str().unwrap();
    for harness in ["omp", "claude-code", "codex"] {
        for (command, allowed) in [
            (format!("ls -a {sib}/.present-notes.txt 2>&1"), true),
            (format!("ls -a {sib}/.release-notes.txt 2>&1"), true),
            (format!("ls -a {app}/.release-notes.txt 2>&1"), true),
            (format!("ls -a {sib}/src/.release-notes.txt"), true),
            (format!("ls -a {sib}/.scratch.md 2>/dev/null"), true),
            (
                format!("ls {sib} | head -3; ls -a {sib}/.release-notes.txt 2>&1"),
                true,
            ),
            (
                format!("test -f {sib}/.release-notes.txt && echo found"),
                true,
            ),
            // A hidden name with no document extension is where a tool keeps
            // its own state or login.
            (format!("ls -a {app}/.aws-session"), false),
            (format!("ls {sib}/.pnpm"), false),
            (format!("ls -a {sib}/.toolstate"), false),
            (format!("ls -a {sib}/.api-token.txt"), false),
            (format!("ls -a {sib}/.secret-notes.md"), false),
            (format!("ls -a {sib}/.netrc"), false),
            (format!("ls -a {sib}/.git-credentials"), false),
            (format!("ls -a {sib}/.pgpass"), false),
            (format!("ls -a {sib}/.npmrc"), false),
            (format!("ls -a {sib}/.env"), false),
            (format!("ls -a {sib}/.env.production"), false),
            (format!("ls -a {sib}/.ssh"), false),
            (format!("ls -a {sib}/.claude"), false),
            (format!("ls -a {sib}/.docker"), false),
            (format!("ls -a {sib}/.kube"), false),
            (format!("ls -a {sib}/.mcp.json"), false),
            (format!("ls -a {sib}/.api-token"), false),
            (format!("ls -a {sib}/.private-key.pem"), false),
            (format!("ls -a {sib}/node_modules/.husky"), false),
            (format!("ls -a {sib}/.cache/notes.txt"), false),
            (format!("ls -a {plain}/.release-notes.txt"), false),
            // A content read of the missing name keeps its own proof.
            (format!("cat {sib}/.release-notes.txt"), false),
        ] {
            let result = evaluate_pre_tool_envelope_with_context(
                harness,
                "PreToolUse",
                &json!({"tool_name":"bash", "tool_input":{"command":command}}),
                None,
                None,
                Some(home),
                Some(app),
            );
            assert_eq!(
                result.minimum_action == "allow",
                allowed,
                "{harness}: {command} => {} / {}",
                result.minimum_action,
                result.reason_code
            );
        }
    }
    let _ = std::fs::remove_dir_all(&root);
}

/// Agents check whether a sibling checkout has its Python environment or a
/// tool cache yet, as `ls -d ~/work/sib/.venv 2>/dev/null` does. The missing
/// folder prints nothing but that it is missing. The same names stay reviewed
/// outside a repository, below a tool's private tree and in a write.
#[test]
fn a_missing_language_tool_folder_in_a_repository_is_allowed() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/absent-repository-hidden-fixtures")
        .join(format!("tool-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for directory in [
        "work/app/.git",
        "work/sib/.git",
        "work/sib/service",
        "work/sib/node_modules/left-pad",
        "work/sib/.madestate",
        "work/sib/.pytest_cache/v",
        "work/plain",
    ] {
        std::fs::create_dir_all(root.join(directory)).unwrap();
    }
    let root = std::fs::canonicalize(&root).unwrap();
    std::os::unix::fs::symlink(root.join("work/plain"), root.join("work/sib/out")).unwrap();
    let home = root.to_str().unwrap();
    let app = root.join("work/app");
    let app = app.to_str().unwrap();
    let sib = root.join("work/sib");
    let sib = sib.to_str().unwrap();
    let plain = root.join("work/plain");
    let plain = plain.to_str().unwrap();
    for harness in ["omp", "claude-code", "codex", "qoder"] {
        for (command, allowed) in [
            (format!("ls -d {sib}/.venv"), true),
            (format!("ls -d {sib}/.venv {app}/.venv 2>/dev/null"), true),
            ("ls -d ~/work/sib/.venv 2>&1".to_owned(), true),
            (format!("stat {sib}/.venv"), true),
            (format!("ls {sib}/.venv/bin | head -5"), true),
            (format!("ls -ld {sib}/service/.venv/bin/pytest"), true),
            (format!("ls -la {sib}/.ruff_cache"), true),
            (format!("ls {sib}/.tox {sib}/.ruff_cache"), true),
            (format!("ls -d {sib}/.pytest_cache/.venv"), true),
            (format!("ls -d {plain}/.venv"), false),
            (format!("ls -d {sib}/out/.venv"), false),
            (format!("ls -d {sib}/node_modules/.venv"), false),
            (format!("ls -d {sib}/node_modules/left-pad/.venv"), false),
            (format!("ls -d {sib}/node_modules/absent/.venv"), false),
            (format!("ls -d {sib}/NODE_MODULES/.venv"), false),
            (
                format!("ls -d {sib}/.venv/lib/python3.12/site-packages/pkg/.pytest_cache"),
                false,
            ),
            (format!("ls -d {sib}/.toolstate/.venv"), false),
            (format!("ls -d {sib}/.madestate/.venv"), false),
            (format!("ls -d {sib}/.venv/.toolstate"), false),
            (format!("ls -d {sib}/.venv/.env"), false),
            (format!("ls -d {sib}/.venv/.ssh"), false),
            (format!("ls -d {sib}/.venv {sib}/.netrc"), false),
            (format!("ls -d {sib}/.venv-login"), false),
            // A search opens what is there by the time it runs, so it does not
            // take the names a listing may ask for.
            (format!("grep -rn word {sib}/.venv"), false),
            (format!("rg word {sib}/.venv"), false),
            (format!("cat {sib}/.venv/*.txt"), false),
            // Only the listing is relieved: a write into the environment
            // plants a program that runs later.
            (format!("echo x > {sib}/.venv/bin/pytest"), false),
        ] {
            let result = evaluate_pre_tool_envelope_with_context(
                harness,
                "PreToolUse",
                &json!({"tool_name":"bash", "tool_input":{"command":command}}),
                None,
                None,
                Some(home),
                Some(app),
            );
            assert_eq!(
                result.minimum_action == "allow",
                allowed,
                "{harness}: {command} => {} / {}",
                result.minimum_action,
                result.reason_code
            );
        }
    }
    let _ = std::fs::remove_dir_all(&root);
}
