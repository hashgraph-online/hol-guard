use super::after_projected;
use std::path::{Path, PathBuf};

/// [`super::after`] for text whose own reach is not under test.
fn after<'a>(command: &'a str, projected: &'a str, root: &Path) -> Option<(&'a str, &'a str)> {
    super::after(command, projected, root, |_| true)
}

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

/// A loader, a pickle or a second interpreter runs the written text as code
/// under any extension.
#[test]
fn a_program_that_can_run_a_file_is_not_reached() {
    let root = workspace("loaders");
    let after_write = |body: &str| {
        let program = format!("python3 - <<'PY'\n{body}\nPY");
        let command = format!("cat > a.json <<'EOF'\n{{}}\nEOF\n{program}");
        after(&command, "cat\npython3 -", &root).is_some()
    };
    for body in [
        "from importlib.machinery import SourceFileLoader\nSourceFileLoader('a', 'a.json').load_module()",
        "import importlib.util as u\nu.spec_from_file_location('a', 'a.json')",
        "import runpy\nrunpy.run_path('a.json')",
        "import imp\nimp.load_source('a', 'a.json')",
        "__loader__.load_module('a')",
        "import pickle\npickle.load(open('a.json', 'rb'))",
        "import subprocess, sys\nsubprocess.run([sys.executable, 'a.json'])",
        "import os\nos.system('python3 a.json')",
        "import os\nos.execv('/usr/bin/python3', ['python3', 'a.json'])",
        "import os\nos.posix_spawn('/usr/bin/python3', ['python3', 'a.json'], {})",
        "from os import execvp as run\nrun('python3', ['python3', 'a.json'])",
        "import asyncio\nasyncio.create_subprocess_exec('python3', 'a.json')",
        "import os\nrun = os.system\nrun('python3 a.json')",
        "import os\nrun = os . execvp\nrun('python3', ['python3', 'a.json'])",
        "import os\ngetattr(os, 'sys' + 'tem')('python3 a.json')",
        "import os\nos.__dict__['system']('python3 a.json')",
    ] {
        assert!(!after_write(body), "{body}");
    }
    for body in [
        "import json\nprint(json.load(open('a.json')))",
        "import os, re\nprint(re.findall('import', open('a.json').read()), os.getcwd())",
        "from pathlib import Path\nassert 'the loader system' in Path('a.json').read_text()",
        "import sqlite3\nsqlite3.connect(':memory:').execute('select 1')",
        "text = open('a.json').read()\nassert text.endswith('system.')\nprint(text.count('exec'))",
    ] {
        assert!(after_write(body), "{body}");
    }
    std::fs::remove_dir_all(root).unwrap();
}

/// Each written text is handed over as the program it would be, and one that
/// fails leaves the whole command on review.
#[test]
fn every_written_text_is_judged_as_a_program() {
    let root = workspace("judged");
    let command = format!(
        "cat > a.md <<'A'\none\nA\nmkdir -p x && cat <<\"B\" > x/b.txt\ntwo\n\nB\n{PROGRAM}"
    );
    let projected = "cat\nmkdir -p x && cat\npython3 -";
    let seen = std::cell::RefCell::new(Vec::new());
    let taken = super::after(&command, projected, &root, |program| {
        seen.borrow_mut().push(program.to_owned());
        true
    });
    assert_eq!(taken, Some((PROGRAM, "python3 -")));
    assert_eq!(
        seen.into_inner(),
        ["python3 - <<'A'\none\nA\n", "python3 - <<\"B\"\ntwo\n\nB\n"]
    );
    let second_fails = |program: &str| !program.contains("two");
    assert_eq!(super::after(&command, projected, &root, second_fails), None);
    std::fs::remove_dir_all(root).unwrap();
}
