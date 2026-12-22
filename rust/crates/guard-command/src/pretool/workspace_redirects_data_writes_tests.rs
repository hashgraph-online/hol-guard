use super::{after, after_projected};
use std::path::PathBuf;

const PROGRAM: &str = "python3 - <<'PY'\nimport json\nPY";

fn workspace(name: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("guard-data-write-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("notes")).unwrap();
    std::fs::write(root.join("notes/old.md"), "old\n").unwrap();
    std::fs::write(root.join("mod.py"), "X = 1\n").unwrap();
    root
}

#[test]
fn data_writes_leave_the_program_that_follows() {
    let root = workspace("taken");
    for (write, projected) in [
        ("cat > a.md <<'EOF'\nhi\nEOF\n", "cat\n"),
        ("cat <<\"END\" > notes/a.csv\nhi\nEND\n", "cat\n"),
        (
            "mkdir -p out/x && cat > out/x/a.json <<'EOF'\n{}\nEOF\n",
            "mkdir -p out/x && cat\n",
        ),
        (
            "cat > a.md <<'A'\ncat > mod.py\nA\ncat > b.txt <<'B'\nhi\nB\n",
            "cat\ncat\n",
        ),
    ] {
        let command = format!("{write}{PROGRAM}");
        let projected = format!("{projected}python3 -");
        assert_eq!(after_projected(&projected), Some("python3 -"), "{command}");
        assert_eq!(
            after(&command, &projected, &root),
            Some((PROGRAM, "python3 -")),
            "{command}"
        );
    }
    std::fs::remove_dir_all(root).unwrap();
}

/// The link count that proves a file has one name is only read on Unix.
#[test]
fn an_existing_data_file_is_taken_only_where_its_links_can_be_counted() {
    let root = workspace("existing");
    let command = format!("cat > notes/old.md <<'EOF'\nhi\nEOF\n{PROGRAM}");
    let expected = cfg!(unix).then_some((PROGRAM, "python3 -"));
    assert_eq!(after(&command, "cat\npython3 -", &root), expected);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn any_other_write_is_not_skipped() {
    let root = workspace("held");
    for write in [
        "cat > mod.py <<'EOF'\nhi\nEOF\n",
        "cat > a.md <<'EOF'\nhi\nEOF\ncat > mod.py <<'EOF'\nhi\nEOF\n",
        "cat > a.pth <<'EOF'\nhi\nEOF\n",
        "cat > Makefile <<'EOF'\nhi\nEOF\n",
        "cat > .hidden.md <<'EOF'\nhi\nEOF\n",
        "cat > .git/a.txt <<'EOF'\nhi\nEOF\n",
        "cat > ../a.md <<'EOF'\nhi\nEOF\n",
        "cat > /tmp/a.md <<'EOF'\nhi\nEOF\n",
        "cat > ~/a.md <<'EOF'\nhi\nEOF\n",
        "cat > $X.md <<'EOF'\nhi\nEOF\n",
        "cat > a.md <<EOF\nhi\nEOF\n",
        "cat >> a.md <<'EOF'\nhi\nEOF\n",
        "cat mod.py > a.md <<'EOF'\nhi\nEOF\n",
        "cat > a.md > mod.py <<'EOF'\nhi\nEOF\n",
        "mkdir -p ../x && cat > a.md <<'EOF'\nhi\nEOF\n",
        "mkdir -p x y && cat > a.md <<'EOF'\nhi\nEOF\n",
    ] {
        let command = format!("{write}{PROGRAM}");
        let count = write.matches("<<").count();
        let projected = format!("{}python3 -", "cat\n".repeat(count));
        assert_eq!(after(&command, &projected, &root), None, "{command}");
    }
    assert_eq!(after_projected("python3 -"), None);
    std::fs::remove_dir_all(root).unwrap();
}

/// A link can make a data name spell a module.
#[cfg(unix)]
#[test]
fn a_linked_target_is_not_skipped() {
    let root = workspace("linked");
    std::os::unix::fs::symlink("../mod.py", root.join("notes/soft.md")).unwrap();
    std::os::unix::fs::symlink("notes", root.join("linked")).unwrap();
    std::fs::hard_link(root.join("mod.py"), root.join("notes/hard.md")).unwrap();
    for target in ["notes/soft.md", "linked/new.md", "notes/hard.md"] {
        let command = format!("cat > {target} <<'EOF'\nhi\nEOF\n{PROGRAM}");
        assert_eq!(after(&command, "cat\npython3 -", &root), None, "{target}");
    }
    std::fs::remove_dir_all(root).unwrap();
}
