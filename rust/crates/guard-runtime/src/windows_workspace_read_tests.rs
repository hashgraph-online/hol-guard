use super::read;
use serde_json::{json, Value};
use std::fs;
use std::path::Path;

fn tree() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    let base = root.path();
    fs::create_dir_all(base.join("src/nested")).unwrap();
    fs::write(base.join("src/a.ts"), "const marker = 1;\nother\n").unwrap();
    fs::write(base.join("src/nested/b.ts"), "nothing here\nmarker again\n").unwrap();
    fs::write(base.join("notes.md"), "one\ntwo\nthree\nfour\n").unwrap();
    root
}

fn run(root: &Path, cwd: &Path, stages: &[&[&str]]) -> Value {
    read(&json!({
        "stages": stages,
        "root": root,
        "cwd": cwd,
    }))
}

fn printed(answer: &Value) -> (String, String, i64) {
    let value = answer.get("value").unwrap_or_else(|| panic!("{answer}"));
    (
        value["stdout"].as_str().unwrap().to_owned(),
        value["stderr"].as_str().unwrap().to_owned(),
        value["status"].as_i64().unwrap(),
    )
}

fn refused(answer: &Value) -> bool {
    answer["reason_code"] == "pytest_restricted_invalid_command"
}

#[test]
fn grep_rg_and_find_print_what_the_tools_print() {
    let root = tree();
    let base = root.path();
    let (out, _, status) = printed(&run(base, base, &[&["grep", "-rn", "marker", "src"]]));
    assert_eq!(status, 0);
    assert!(out.contains("src/a.ts:1:const marker = 1;\n"), "{out}");
    assert!(out.contains("src/nested/b.ts:2:marker again\n"), "{out}");

    let (out, _, status) = printed(&run(base, base, &[&["grep", "-rl", "absent-word", "src"]]));
    assert_eq!((out.as_str(), status), ("", 1));

    let (out, _, status) = printed(&run(base, base, &[&["rg", "-l", "marker"]]));
    assert_eq!(status, 0);
    let mut lines: Vec<_> = out.lines().collect();
    lines.sort_unstable();
    assert_eq!(lines, ["src/a.ts", "src/nested/b.ts"]);

    let (out, _, status) = printed(&run(
        base,
        base,
        &[&["find", "src", "-name", "*.ts", "-type", "f"]],
    ));
    assert_eq!(status, 0);
    let mut lines: Vec<_> = out.lines().collect();
    lines.sort_unstable();
    assert_eq!(lines, ["src/a.ts", "src/nested/b.ts"]);

    let (out, _, status) = printed(&run(base, base, &[&["sed", "-n", "2,3p", "notes.md"]]));
    assert_eq!((out.as_str(), status), ("two\nthree\n", 0));
}

#[test]
fn a_pipeline_runs_in_order_from_the_working_directory() {
    let root = tree();
    let base = root.path();
    let cwd = base.join("src");
    let (out, _, status) = printed(&run(
        base,
        &cwd,
        &[
            &["grep", "-rl", "marker", "."],
            &["sort"],
            &["head", "-n", "1"],
        ],
    ));
    assert_eq!((out.as_str(), status), ("./a.ts\n", 0));
}

#[test]
fn git_metadata_and_credential_files_are_absent() {
    let root = tree();
    let base = root.path();
    fs::create_dir_all(base.join(".git")).unwrap();
    fs::write(base.join(".git/config"), "marker\n").unwrap();
    fs::write(base.join(".env"), "marker=secret\n").unwrap();
    fs::write(base.join("src/.env.local"), "marker=secret\n").unwrap();
    let (out, _, _) = printed(&run(base, base, &[&["grep", "-rn", "marker", "."]]));
    assert!(!out.contains(".git"), "{out}");
    assert!(!out.contains(".env"), "{out}");
    assert!(!out.contains("secret"), "{out}");
    let (out, _, _) = printed(&run(base, base, &[&["find", ".", "-name", "*env*"]]));
    assert_eq!(out, "");
    for stages in [
        &[&["cat", ".env"][..]][..],
        &[&["cat", ".git/config"][..]][..],
    ] {
        let (out, _, status) = printed(&run(base, base, stages));
        assert!(!out.contains("marker"), "{stages:?}: {out}");
        assert_ne!(status, 0, "{stages:?}");
    }
}

#[cfg(unix)]
#[test]
fn a_link_out_of_the_root_and_a_hard_link_are_never_read() {
    let root = tree();
    let base = root.path();
    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("secret.txt"), "marker outside\n").unwrap();
    std::os::unix::fs::symlink(outside.path().join("secret.txt"), base.join("linked.txt")).unwrap();
    std::os::unix::fs::symlink(outside.path(), base.join("linked-dir")).unwrap();
    fs::hard_link(outside.path().join("secret.txt"), base.join("hard.txt")).unwrap();

    let (out, _, _) = printed(&run(base, base, &[&["grep", "-rn", "marker", "."]]));
    assert!(!out.contains("outside"), "{out}");
    for name in ["linked.txt", "linked-dir/secret.txt", "hard.txt"] {
        let (out, _, status) = printed(&run(base, base, &[&["cat", name]]));
        assert!(!out.contains("outside"), "{name}: {out}");
        assert_ne!(status, 0, "{name}");
    }
}

#[test]
fn a_plan_that_leaves_the_root_or_the_grammar_is_refused() {
    let root = tree();
    let base = root.path();
    let outside = tempfile::tempdir().unwrap();
    for stages in [
        &[&["cat", "../notes.md"][..]][..],
        &[&["cat", "/etc/hosts"][..]][..],
        &[&["grep", "-rn", "marker", ".."][..]][..],
        &[&["rm", "notes.md"][..]][..],
        &[&["sed", "-i", "s/a/b/", "notes.md"][..]][..],
        &[&["find", ".", "-delete"][..]][..],
        &[&["cat", "notes.md"][..], &["sh"][..]][..],
    ] {
        assert!(refused(&run(base, base, stages)), "{stages:?}");
    }
    // A working directory outside the root is refused whatever it reads.
    assert!(refused(&run(base, outside.path(), &[&["cat", "notes.md"]])));
    assert!(refused(&read(
        &json!({"stages": [["cat", "notes.md"]], "root": base})
    )));
}
