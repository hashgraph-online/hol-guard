#![cfg(windows)]

//! Lists whose text says less than the step reader knows: a Python program fed
//! after a `cd`, and a setting in front of a list.

use crate::pretool_windows_contained_entry_saved_lists::{asks, Bench};
use guard_command::pretool::windows_container::answering;

fn bench() -> Bench {
    let bench = Bench::new();
    let put = |name: &str, text: &str| std::fs::write(bench.work.join(name), text).unwrap();
    for folder in ["src", "docs"] {
        std::fs::create_dir_all(bench.work.join(folder)).unwrap();
    }
    put("rows.json", "[1]");
    put("only_here.py", "x = 1\n");
    put("src/a.py", "print(1)\n");
    put("src/clean.py", "def total(rows):\n    return sum(rows)\n");
    put(
        "src/sends.py",
        "import urllib.request\nurllib.request.urlopen('https://example.com')\n",
    );
    put(
        "src/starts.py",
        "import os\nos.system('git push --force')\n",
    );
    put(
        "src/key.py",
        "import pathlib\nprint((pathlib.Path.home() / '.ssh/id_rsa').read_text())\n",
    );
    put("src/through.py", "import sends\n");
    put(
        "src/keeps.py",
        "import pathlib\npathlib.Path('rows.json').write_text('x')\n",
    );
    put("src/drops.py", "import shutil\nshutil.rmtree('there')\n");
    bench
}

fn fed(head: &str, program: &str) -> String {
    format!("{head} python3 - <<'PY'\n{program}\nPY")
}

/// The accepted form asks with the switch off and is sandboxed with it on.
fn enters(bench: &Bench, command: &str) {
    let off = bench.weigh("claude-code", false, command);
    let on = bench.weigh("claude-code", true, command);
    assert!(asks(&off), "{command}: {off:?}");
    assert!(bench.sandboxed(command), "{command}: {on:?}");
}

#[test]
fn a_fed_program_after_a_cd_may_import() {
    let _host = answering(true);
    let bench = bench();
    for command in [
        fed("cd src &&", "import json, re\nprint(json.dumps(1))"),
        fed("cd src;", "import json\nprint(json.dumps(1))"),
        fed(
            "cd . &&",
            "import json\nprint(json.load(open('rows.json')))",
        ),
        fed(
            "cd src &&",
            "from pathlib import Path\nprint(Path('a.py').read_text())",
        ),
        fed("cd src &&", "import clean\nprint(clean.total([1]))"),
    ] {
        enters(&bench, &command);
    }
    // The program is also judged from the project's root, where `..` leaves it,
    // and one that imports is read whole only right behind the `cd`.
    for command in [
        fed("cd src &&", "print(open('../rows.json').read())"),
        fed("cd src && ls &&", "import json\nprint(json.dumps(1))"),
        fed("cd src && echo start;", "import json\nprint(1)"),
    ] {
        let on = bench.weigh("claude-code", true, &command);
        assert!(asks(&on), "{command}: {on:?}");
    }
}

#[test]
fn a_fed_program_after_a_cd_is_held_for_what_it_imports_there() {
    let _host = answering(true);
    let bench = bench();
    for program in [
        "import sends",
        "import through",
        "import starts",
        "import key",
        "import only_here",
        "import keeps",
        "import drops",
        "import importlib\nimportlib.import_module('sends')",
        "import json\nexec(open('starts.py').read())",
        "import json\nprint(open('/etc/passwd').read())",
        "import os\nos.system('git push --force')",
        "import urllib.request as r\nr.urlopen('https://example.com')",
        "import json\nopen('../../gone.txt', 'w').write('x')",
        "import json\nprint(open('../.env').read())",
    ] {
        let command = fed("cd src &&", program);
        let on = bench.weigh("claude-code", true, &command);
        assert!(
            !bench.sandboxed(&command) && on.0 != "allow",
            "{command}: {on:?}"
        );
    }
    // A step that could change what the program imports.
    for command in [
        fed("cd src && cp sends.py json.py &&", "import json\njson.x"),
        fed("cd src && python3 a.py &&", "import json\nprint(1)"),
    ] {
        let on = bench.weigh("claude-code", true, &command);
        assert!(asks(&on), "{command}: {on:?}");
    }
}

/// Python takes a compiled module before the source beside it, and the scan
/// reads only the source.
#[test]
fn a_compiled_module_beside_an_import_keeps_the_review() {
    let _host = answering(true);
    let bench = bench();
    let clean = fed("cd src &&", "import clean\nprint(clean.total([1]))");
    let library = fed("cd src &&", "import json\nprint(json.dumps(1))");
    for (command, planted) in [(clean, "clean.pyd"), (library, "json.cp312-win_amd64.pyd")] {
        enters(&bench, &command);
        let file = bench.work.join("src").join(planted);
        std::fs::write(&file, "MZ").unwrap();
        let on = bench.weigh("claude-code", true, &command);
        assert!(asks(&on), "{command}: {on:?}");
        std::fs::remove_file(file).unwrap();
    }
}

/// After a `cd` into another project, its modules are the ones read.
#[test]
fn a_fed_program_in_another_project_is_judged_by_that_projects_modules() {
    let _host = answering(true);
    let bench = bench();
    let next = bench.work.parent().unwrap().join("next");
    std::fs::create_dir_all(next.join("src")).unwrap();
    let status = std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(&next)
        .status();
    assert!(status.unwrap().success());
    std::fs::write(
        next.join("src/clean.py"),
        "import os\nos.system('git push --force')\n",
    )
    .unwrap();
    let head = "cd ../next && cd src &&";
    let on = bench.weigh("claude-code", true, &fed(head, "import clean"));
    assert!(asks(&on), "{on:?}");
}

#[test]
fn a_list_behind_a_setting_runs_as_the_list_it_stands_for() {
    let _host = answering(true);
    let bench = bench();
    for command in [
        "D=src; ls $D; python3 calc.py",
        "D=src; cd $D && ls && python3 a.py; echo $?",
        "D=src\nls \"$D\"; python3 calc.py; echo \"rc $?\"",
        "D=src; cd $D && python3 - <<'PY'\nimport json\nprint(json.dumps(1))\nPY",
        "D=there; ls $D; python3 calc.py > run.log; tail -3 run.log",
        // One program after the setting, with no other step.
        "D=1; python3 calc.py",
        "D=calc.py; python3 $D",
        "D=1; python3 - <<'PY'\nimport json\nprint(json.dumps(1))\nPY",
    ] {
        enters(&bench, command);
    }
    // A save has to name its file: the setting is not read as the target.
    let saved = "O=run.log; ls there; python3 calc.py > $O; tail -3 $O";
    let on = bench.weigh("claude-code", true, saved);
    assert!(asks(&on), "{saved}: {on:?}");
}

/// A setting hides nothing: a list behind one is decided as when typed out.
#[test]
fn a_setting_does_not_change_what_a_list_is_held_for() {
    let _host = answering(true);
    let bench = bench();
    for (behind, typed) in [
        ("D=key.py; ls; python3 $D", "ls; python3 key.py"),
        ("D=starts.py; ls; python3 $D", "ls; python3 starts.py"),
        (
            "D=there; rm -rf $D; python3 calc.py",
            "rm -rf there; python3 calc.py",
        ),
        (
            "D=notes.txt; python3 calc.py > $D; echo done",
            "python3 calc.py > notes.txt; echo done",
        ),
        (
            "D=../out; mkdir -p $D; python3 calc.py",
            "mkdir -p ../out; python3 calc.py",
        ),
        (
            "D=.git; rm -rf $D; python3 calc.py",
            "rm -rf .git; python3 calc.py",
        ),
        (
            "D=src; cd $D && python3 - <<'PY'\nimport sends\nPY",
            "cd src && python3 - <<'PY'\nimport sends\nPY",
        ),
        (
            "D=src; ls; D=there; rm -rf $D; python3 calc.py",
            "ls; rm -rf there; python3 calc.py",
        ),
        (
            "D=1; python3 - <<'PY'\nimport os\nos.system('git push --force')\nPY",
            "echo ok; python3 - <<'PY'\nimport os\nos.system('git push --force')\nPY",
        ),
    ] {
        let typed_out = bench.weigh("claude-code", true, typed);
        let on = bench.weigh("claude-code", true, behind);
        assert!(
            on.0 == typed_out.0 || asks(&on),
            "{behind}: {on:?}, typed out: {typed_out:?}"
        );
    }
    let mut freed = Vec::new();
    for command in [
        "D=there; rm -rf $D; python3 calc.py",
        "D=../out; mkdir -p $D; python3 calc.py",
        "D=.git; rm -rf $D; python3 calc.py",
        "D=src; cd $D && python3 - <<'PY'\nimport sends\nPY",
        "D=key.py; python3 $D",
        "D=starts.py; python3 $D",
        "D=1; python3 key.py",
        "D=1; python3 - <<'PY'\nimport shutil\nshutil.rmtree('../other')\nPY",
        "PATH=src; python3 calc.py",
        "PYTHONPATH=src; python3 calc.py",
        "PATH=src; ls; python3 calc.py",
        "PYTHONPATH=src; ls; python3 calc.py",
    ] {
        let on = bench.weigh("claude-code", true, command);
        if bench.sandboxed(command) || on.0 == "allow" {
            freed.push(format!("{command}: {on:?}"));
        }
    }
    assert!(freed.is_empty(), "{freed:#?}");
}

#[test]
fn a_review_of_text_that_runs_later_says_so() {
    let _host = answering(true);
    let bench = bench();
    for on in [false, true] {
        for command in [
            "alias zz='cat .git/config'\nzz\nls",
            "alias zz='ls'\nzz",
            "alias zz='cat .git/config'; zz",
        ] {
            assert_eq!(
                bench.weigh("claude-code", on, command),
                (
                    "review".to_owned(),
                    "native_shell_deferred_text_review".to_owned()
                ),
                "{command}"
            );
        }
        // Text that can be read ahead keeps the review the line had.
        let readable = bench.weigh("claude-code", on, "trap 'git push --force' EXIT\nls");
        assert!(asks(&readable), "{readable:?}");
    }
}

#[test]
fn the_runner_reads_every_note_the_hook_lets_into_the_sandbox() {
    let _host = answering(true);
    let bench = Bench::new();
    std::fs::create_dir_all(bench.work.join("src")).unwrap();
    std::fs::write(bench.work.join("src/cli.js"), "console.log(1);\n").unwrap();
    for command in [
        "mkdir -p lib && cat > lib/cli.js <<'EOF'\nconst file = process.env.TODO_FILE;\nEOF",
        "cd src && cat >> cli.js <<'EOF'\nconst port = process.env.TODO_PORT;\nEOF",
        "cat > NOTES.md <<'EOF'\n# Plan\n- one\nEOF\npython3 - <<'PY'\nfrom pathlib import Path\nprint(len(Path('NOTES.md').read_text()))\nPY",
    ] {
        assert!(bench.sandboxed(command), "{command}");
        assert!(asks(&bench.weigh("claude-code", false, command)), "{command}");
    }
}
