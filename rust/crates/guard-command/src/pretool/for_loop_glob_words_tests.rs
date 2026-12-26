use super::expand;
use std::path::{Path, PathBuf};

fn tree(label: &str, files: &[&str]) -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/for-loop-glob-words")
        .join(format!("{label}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("home/project")).unwrap();
    for file in files {
        let parent = root.join("home/project").join(file);
        std::fs::create_dir_all(parent.parent().unwrap()).unwrap();
        std::fs::write(root.join("home/project").join(file), "x\n").unwrap();
    }
    std::fs::canonicalize(root).unwrap()
}

fn expanded(root: &Path, command: &str) -> Option<String> {
    let home = root.join("home");
    let cwd = home.join("project");
    let context = crate::pretool::PathContext::for_session(
        Some(home.to_str().unwrap()),
        Some(cwd.to_str().unwrap()),
        None,
    );
    expand(command, context)
}

#[test]
fn a_loop_pattern_is_written_out_as_the_names_it_matches() {
    let root = tree("plain", &["b.md", "a.md", "notes.txt"]);
    assert_eq!(
        expanded(&root, "for f in *.md; do wc -l < \"$f\"; done").as_deref(),
        Some("for f in a.md b.md; do wc -l < \"$f\"; done")
    );
    assert_eq!(
        expanded(
            &root,
            "for f in notes.txt ?.md\ndo n=$(wc -l < \"$f\"); echo \"$n\"; done"
        )
        .as_deref(),
        Some("for f in notes.txt a.md b.md\ndo n=$(wc -l < \"$f\"); echo \"$n\"; done")
    );
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_neighbour_the_pattern_cannot_match_does_not_hold_the_loop() {
    let root = tree(
        "neighbours",
        &["src/one.ts", "src/caf\u{e9}.ts", "src/path with spaces.ts"],
    );
    assert_eq!(
        expanded(&root, "for f in src/*e.ts; do wc -l < \"$f\"; done").as_deref(),
        Some("for f in src/one.ts; do wc -l < \"$f\"; done")
    );
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_loop_keeps_its_pattern_unless_every_match_is_a_plain_readable_name() {
    let root = tree("refused", &["a.md", "c d.md", "key.pem", "-e.txt"]);
    for command in [
        // A name holding a blank would split once written out.
        "for f in *.md; do wc -l < \"$f\"; done",
        // A key file keeps the read reviewed.
        "for f in *.pem; do wc -l < \"$f\"; done",
        // A name that reads as an option.
        "for f in *.txt; do wc -l < \"$f\"; done",
        // A pattern that matches nothing has nothing to write out.
        "for f in *.rs; do wc -l < \"$f\"; done",
        // A step before the loop could add a name before the header expands.
        "touch x.md; for f in *.md; do wc -l < \"$f\"; done",
        // Nothing matches in a folder that is not there.
        "for f in docs/*.md; do wc -l < \"$f\"; done",
        "for f in \"*.md\"; do wc -l < \"$f\"; done",
        "for f in $HOME/*.md; do wc -l < \"$f\"; done",
        // A loop with no pattern is the unroller's to read.
        "for f in a.md; do wc -l < \"$f\"; done",
        "for 1f in *.md; do wc -l < \"$f\"; done",
        "for f in *.md do wc -l < \"$f\"; done",
    ] {
        assert_eq!(expanded(&root, command), None, "{command}");
    }
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_loop_pattern_below_a_folder_or_after_other_steps_is_written_out() {
    let root = tree(
        "folders",
        &["src/b.ts", "src/a.ts", "src/c.js", "pk/x/m.json", "top.md"],
    );
    for (command, written) in [
        (
            "for f in src/*.ts; do wc -l < \"$f\"; done",
            "for f in src/a.ts src/b.ts; do wc -l < \"$f\"; done",
        ),
        (
            "for f in ./src/*.js top.md; do wc -l < \"$f\"; done; ls src",
            "for f in ./src/c.js top.md; do wc -l < \"$f\"; done; ls src",
        ),
        (
            "for f in src/*.{ts,js}; do wc -l < \"$f\"; done",
            "for f in src/a.ts src/b.ts src/c.js; do wc -l < \"$f\"; done",
        ),
        (
            "for f in pk/*/m.json; do wc -l < \"$f\"; done",
            "for f in pk/x/m.json; do wc -l < \"$f\"; done",
        ),
        (
            "ls src; echo start && for f in src/*.ts; do wc -l < \"$f\"; done",
            "ls src; echo start && for f in src/a.ts src/b.ts; do wc -l < \"$f\"; done",
        ),
        (
            "cd ./src && for f in *.ts; do wc -l < \"$f\"; done",
            "cd ./src && for f in a.ts b.ts; do wc -l < \"$f\"; done",
        ),
    ] {
        assert_eq!(
            expanded(&root, command).as_deref(),
            Some(written),
            "{command}"
        );
    }
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_step_that_could_change_what_the_pattern_matches_keeps_it() {
    let root = tree("steps", &["src/a.ts", "a.ts"]);
    for before in [
        "touch src/x.ts;",
        "ln -s ../key src/x.ts;",
        "echo x > src/x.ts;",
        "cp a.ts src/b.ts &&",
        "git checkout main;",
        // The header would be read in another folder or by another shell.
        "cd src;",
        "cd ../project/src &&",
        "cd missing &&",
        "ls; cd src &&",
        "set -f;",
        "shopt -s nullglob;",
        // Whether the loop runs at all depends on a step that failed.
        "ls src ||",
    ] {
        let command = format!("{before} for f in *.ts; do wc -l < \"$f\"; done");
        assert_eq!(expanded(&root, &command), None, "{command}");
    }
    let _ = std::fs::remove_dir_all(root);
}
