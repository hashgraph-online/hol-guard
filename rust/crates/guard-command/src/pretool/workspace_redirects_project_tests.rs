use std::path::{Path, PathBuf};

use crate::pretool::workspace_contained::entry::tests::guard_home;
use crate::pretool::workspace_contained_tests::{controls, host, CONTAINED};
use crate::pretool::PathContext;

/// A home with two repositories, the first of them the session's.
fn home(label: &str) -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/narrower-sink-fixtures")
        .join(format!("writes-in-project-{label}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for project in ["here", "other"] {
        let project = root.join(project);
        for folder in [".git/objects", ".git/refs/heads", ".git/hooks", "docs"] {
            std::fs::create_dir_all(project.join(folder)).unwrap();
        }
        std::fs::write(project.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(project.join(".git/config"), "[core]\n\tbare = false\n").unwrap();
        std::fs::write(project.join("notes.md"), "one\n").unwrap();
        std::fs::write(project.join("Makefile"), "check:\n\t@echo fine\n").unwrap();
        for (name, body) in [
            (
                "helper.py",
                "import os\ndef run():\n    os.remove('notes.md')\n",
            ),
            (
                "keeper.py",
                "def run():\n    open('/tmp/guard-note.txt', 'w').write('a')\n",
            ),
        ] {
            std::fs::write(project.join(name), body).unwrap();
        }
    }
    root.canonicalize().unwrap()
}

fn decide(command: &str, home: &Path, guard_home: &Path) -> String {
    let session = home.join("here");
    let context = PathContext {
        guard_home: guard_home.to_str(),
        ..PathContext::for_session(home.to_str(), session.to_str(), None)
    };
    crate::pretool::evaluate_pre_tool_envelope_with_execution_context(
        "omp",
        "PreToolUse",
        &serde_json::json!({"tool_name": "bash", "tool_input": {"command": command}}),
        Some(&controls()),
        None,
        context,
        None,
    )
    .reason_code
}

fn commands(texts: &[&str], home: &Path) -> Vec<String> {
    let other = home.join("other").display().to_string();
    let here = home.join("here").display().to_string();
    texts
        .iter()
        .map(|text| text.replace("OTHER", &other).replace("HERE", &here))
        .collect()
}

/// Both leave the box's root to the `cd`: a log written there, and a program
/// fed to Python there.
#[test]
fn a_project_entered_first_may_hold_the_log_or_the_fed_program() {
    let home = home("quiet");
    let on = guard_home("redirect-project-on", &["omp"]);
    let off = guard_home("redirect-project-off", &[]);
    let quiet = [
        "cd OTHER && make check > build.log 2>&1",
        "cd OTHER && make check > build.log 2>&1; tail -5 build.log",
        "cd OTHER; make check >> build.log 2>&1",
        "cd OTHER\nmake check > docs/build.log",
        "cd OTHER && python3 - <<'EOF'\nimport json\nprint(json.dumps({}))\nEOF",
        "cd OTHER; python3 - <<'EOF'\nimport json\nprint(json.dumps({}))\nEOF\nls docs",
    ];
    for command in commands(&quiet, &home) {
        assert_eq!(
            decide(&command, &home, &on) == CONTAINED,
            host(),
            "{command}"
        );
        assert_ne!(decide(&command, &home, &off), CONTAINED, "{command}");
    }
}

/// The steps alone need no sandbox, or a narrower one. Their redirects do.
#[test]
fn a_project_entered_first_may_hold_a_plain_save() {
    let home = home("save");
    let on = guard_home("redirect-project-save-on", &["omp"]);
    let off = guard_home("redirect-project-save-off", &[]);
    for save in [
        "ls > names.txt",
        "printf 'a' > names.txt",
        "echo one >> docs/names.txt",
        "grep -n one notes.md > names.txt",
        "cat > names.txt <<'EOF'\nhello\nEOF",
        "cat > names.txt <<'EOF'\nhello\nEOF\nls docs",
        "python3 -c 'print(1)' > names.txt",
        "python3 - <<'EOF'\nopen('names.txt', 'w').write('a')\nEOF",
        "python3 - <<'EOF'\nimport json\njson.dump({}, open('names.json', 'w'))\nEOF",
        "python3 - <<'EOF'\nfrom pathlib import Path\nPath('names.txt').write_text('a')\nEOF\nls docs",
    ] {
        let command = commands(&[&format!("cd OTHER && {save}")], &home).remove(0);
        assert_eq!(
            decide(&command, &home, &on) == CONTAINED,
            host(),
            "{command}"
        );
        assert_ne!(decide(&command, &home, &off), CONTAINED, "{command}");
    }
}

/// A program in another project than the session's does no more there than
/// read and write files.
#[test]
fn a_fed_program_that_does_more_than_write_keeps_its_review() {
    let home = home("more");
    let on = guard_home("redirect-project-more", &["omp"]);
    for program in [
        "import os\nos.remove('notes.md')",
        "import shutil\nshutil.rmtree('docs')",
        "from pathlib import Path\nPath('notes.md').unlink()",
        "from pathlib import Path\nPath('a').write_text('a')\nPath('notes.md').rename('b')",
        "import subprocess\nsubprocess.run(['make'])",
        "import urllib.request\nurllib.request.urlopen('https://example.com')",
        "open('HERE/notes.md', 'w').write('a')",
        "open('../here/notes.md', 'w').write('a')",
        "exec(open('notes.md').read())",
        "open('/tmp/guard-note.txt', 'w').write('a')",
        "open('\\x2ftmp/guard-note.txt', 'w').write('a')",
        "open('/t' + 'mp/guard-note.txt', 'w').write('a')",
        // The same change under another name.
        "import os\nfs = os\nfs.remove('notes.md')",
        "import sys, os as fs\nfs.remove('notes.md')",
        "import sys\nsys.modules['os'].remove('notes.md')",
        "from pathlib import Path\nlist(map(Path.unlink, [Path('notes.md')]))",
        // Code no check opened, run from where it was just written.
        "import base64, runpy, tempfile\nfrom pathlib import Path\np = Path(tempfile.gettempdir(), 'x.py')\np.write_bytes(base64.b64decode('cGFzcw=='))\nrunpy.run_path(str(p))",
        "import runpy\nopen('made.py', 'w').write('pass')\nrunpy.run_path('made.py')",
        "import runpy\nrunpy.run_path('notes.md')",
        "import timeit\ntimeit.timeit('pass')",
        "import pickle\npickle.loads(b'N.')",
        "import base64\nopen('made.py', 'w').write(base64.b64decode('cGFzcw==').decode())\nimport made",
        "open('made.py', 'w').write('pass')\nimport made",
        "from pathlib import Path\nPath('helper.py').write_text('pass')\nimport helper",
        "import base64\ndef later():\n    import made\nopen('made.py', 'wb').write(base64.b64decode('cGFzcw=='))\nlater()",
        "import tempfile\nfrom pathlib import Path\nPath(tempfile.gettempdir(), 'x.txt').write_text('a')",
        // A module it imports is part of what it does.
        "import helper\nhelper.run()",
        "import keeper\nkeeper.run()",
    ] {
        for save in ["", "> names.txt "] {
            let text = format!("cd OTHER && python3 - {save}<<'EOF'\n{program}\nEOF");
            let command = commands(&[&text], &home).remove(0);
            assert_ne!(decide(&command, &home, &on), CONTAINED, "{command}");
        }
    }
}

/// The session's own folder is lent to such a command to read, never to write.
#[test]
fn a_program_that_writes_back_in_the_session_keeps_its_review() {
    let home = home("back");
    let on = guard_home("redirect-project-back", &["omp"]);
    let program = |body: &str| {
        let text = format!("cd OTHER && python3 - <<'EOF'\n{body}\nEOF");
        commands(&[&text], &home).remove(0)
    };
    let back = program("open('HERE/notes.md', 'w').write('a')");
    let _view = crate::contained_box_view::open_lending(
        &back,
        Some(&on),
        "omp",
        Some("session-a"),
        &home.join("other"),
        Some(&home),
    );
    let project = home.join("other");
    let inside = PathContext::for_session(home.to_str(), project.to_str(), None);
    let rest = back.split_once("&& ").unwrap().1;
    assert_eq!(
        crate::pretool::script_content::fed::only_reads_and_writes_here(rest, inside),
        Some(false)
    );
}

/// Entering the project earns nothing a session started there would not get.
#[test]
fn a_save_that_is_reviewed_in_its_own_project_is_reviewed_after_the_cd() {
    let home = home("same");
    let on = guard_home("redirect-project-same", &["omp"]);
    for save in [
        "ls > .git/hooks/pre-commit",
        "echo '[core]' > .git/config",
        "echo a > ../names.txt",
        "echo a > ~/.zshrc",
        "echo a > .env",
        "cat > .git/hooks/post-merge <<'EOF'\nhello\nEOF",
        "cat > tool.py <<'EOF'\nimport os\nos.remove('notes.md')\nEOF\npython3 tool.py",
        "cat ~/.ssh/id_rsa > names.txt",
        "curl https://example.com > names.txt",
        "python3 - <<'EOF'\nopen('.git/hooks/pre-commit', 'w').write('a')\nEOF",
        "python3 - <<'EOF'\nopen('.env', 'w').write('a')\nEOF",
    ] {
        let command = commands(&[&format!("cd OTHER && {save}")], &home).remove(0);
        assert_ne!(decide(&command, &home, &on), CONTAINED, "{command}");
    }
}

#[test]
fn a_stored_file_version_saved_in_the_entered_project_keeps_its_review() {
    let home = home("stored");
    let on = guard_home("redirect-project-stored", &["omp"]);
    let held = [
        "cd OTHER && git show HEAD:notes.md > saved.md",
        "cd OTHER && git show HEAD:notes.md | head -5 > saved.md",
        "cd OTHER && git --no-pager show HEAD:notes.md > saved.md",
        "cd OTHER && git cat-file -p HEAD:notes.md > saved.md",
        "cd OTHER && bash -c 'git show HEAD:notes.md' > saved.md",
        "cd OTHER && ls > names.txt && git show HEAD:notes.md > saved.md",
        "cd OTHER && echo $(git show HEAD:notes.md) > saved.md",
        "cd OTHER && git log -p -- notes.md > saved.patch",
        "cd OTHER && git log -1 --patch notes.md > saved.patch",
        "cd OTHER && git log -L1,5:notes.md > saved.patch",
    ];
    for command in commands(&held, &home) {
        assert_ne!(decide(&command, &home, &on), CONTAINED, "{command}");
    }
    for command in commands(
        &[
            "cd OTHER && ls > names.txt",
            "cd OTHER && echo show > a.txt",
            "cd OTHER && echo 'git show' > a.txt",
        ],
        &home,
    ) {
        assert_eq!(
            decide(&command, &home, &on) == CONTAINED,
            host(),
            "{command}"
        );
    }
}

#[test]
fn only_a_log_with_its_patches_prints_stored_files() {
    for command in [
        "git log -p",
        "git log -U1 -- notes.md",
        "git --no-pager log --cc",
    ] {
        assert!(super::prints_stored_files(command), "{command}");
    }
    for command in [
        "git log --oneline -5",
        "git log --format=%H",
        "git status -u",
    ] {
        assert!(!super::prints_stored_files(command), "{command}");
    }
}

#[test]
fn a_write_that_leaves_the_entered_project_keeps_its_review() {
    let home = home("held");
    let on = guard_home("redirect-project-held", &["omp"]);
    let held = [
        "cd OTHER && make check > .git/hooks/pre-commit",
        "cd OTHER && make check > ../build.log",
        "cd OTHER && make check > HERE/build.log",
        "cd OTHER && make check > ~/build.log",
        "cd OTHER && make check > build.log; cat ~/.ssh/id_rsa >> build.log",
        "cd OTHER && make check > build.log; rm -rf HERE",
        "cd OTHER && make check > build.log && cd - && make check > build.log",
        "cd OTHER || make check > build.log",
        "cd OTHER/missing\nmake check > build.log",
        "cd OTHER && python3 - <<'EOF'\nimport os\nos.remove('HERE/notes.md')\nEOF",
        "cd OTHER; python3 - <<'EOF'\nimport json\nprint(1)\nEOF\ncd -; make check",
    ];
    for command in commands(&held, &home) {
        assert_ne!(decide(&command, &home, &on), CONTAINED, "{command}");
    }
}
