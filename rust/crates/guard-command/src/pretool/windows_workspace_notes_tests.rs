use super::super::{split, split_boxed, Step};
use super::*;
use std::fs;
use std::path::PathBuf;

struct Fixture {
    _temp: tempfile::TempDir,
    home: PathBuf,
    app: PathBuf,
}

fn fixture() -> Fixture {
    let temp = tempfile::Builder::new().prefix("notes").tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap().join("home");
    let app = home.join("app");
    for name in [
        "package.json",
        ".env",
        ".git/config",
        "README.md",
        "docs/guide.md",
        "src/one.py",
        "test_calc.py",
    ] {
        let path = app.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, "x").unwrap();
    }
    Fixture {
        _temp: temp,
        home,
        app,
    }
}

impl Fixture {
    fn read(&self, command: &str) -> Option<Chain> {
        split_boxed(command, &self.app, self.home.to_str())
    }

    /// What each note of `command` writes: the file's name, whether it is
    /// added to, and the text.
    fn notes(&self, command: &str) -> Vec<(String, bool, String)> {
        assert!(
            split(command, &self.app, self.home.to_str()).is_none(),
            "read without the sandbox's file steps: {command}"
        );
        let chain = self
            .read(command)
            .unwrap_or_else(|| panic!("not read: {command}"));
        chain.steps.iter().filter_map(written).collect()
    }
}

fn written(step: &Step) -> Option<(String, bool, String)> {
    match &step.action {
        Action::Files(FileStep::Write { to, text, append }) => Some((
            to.file_name()?.to_str()?.to_owned(),
            *append,
            text.to_owned(),
        )),
        _ => None,
    }
}

fn note(name: &str, append: bool, text: &str) -> (String, bool, String) {
    (name.to_owned(), append, text.to_owned())
}

#[test]
fn a_note_is_written_with_the_text_it_was_typed_with() {
    let f = fixture();
    let text = "# Title\n\n  it's `$HOME` && rm -rf / # \"quoted\"\n";
    for command in [
        format!("cat > notes.md <<'EOF'\n{text}EOF"),
        format!("cat > notes.md <<'EOF'\n{text}EOF\n"),
        format!("cat >notes.md << \"EOF\"\n{text}EOF"),
        format!("cat <<'EOF' > notes.md\n{text}EOF"),
        format!("cd docs && cat > notes.md <<'EOF'\n{text}EOF"),
        format!("cd docs\ncat > notes.md <<'EOF'\n{text}EOF"),
        format!("mkdir -p more && cat > more/notes.md <<'EOF'\n{text}EOF"),
        format!("cat > notes.md <<'EOF' && cat notes.md\n{text}EOF"),
        format!("cat > notes.md <<'EOF' &&\n{text}EOF\nhead -3 README.md"),
        format!("cat > notes.md <<'EOF';\n{text}EOF\nwc -l notes.md; echo done"),
    ] {
        assert_eq!(
            f.notes(&command),
            [note("notes.md", false, text)],
            "{command}"
        );
    }
    assert_eq!(
        f.notes("cat >> README.md <<'EOF'\nmore\nEOF"),
        [note("README.md", true, "more\n")]
    );
    assert_eq!(
        f.notes("cat > empty.md <<'EOF'\nEOF"),
        [note("empty.md", false, "")]
    );
}

#[test]
fn several_notes_keep_their_own_text_and_order() {
    let f = fixture();
    let command =
        "cat > a.md <<'A'\none\nB\nA\ncat > docs/b.txt <<'B'\ntwo\nA\nB\nhead -1 a.md docs/b.txt";
    assert_eq!(
        f.notes(command),
        [
            note("a.md", false, "one\nB\n"),
            note("b.txt", false, "two\nA\n")
        ]
    );
}

/// The commands of the two Gauntlet cases that this reader is for.
#[test]
fn the_commands_of_the_live_cases_are_read() {
    let f = fixture();
    let first = "const file = process.env.TODO_FILE ?? 'todos.json';\nconsole.log(file);\n";
    assert_eq!(
        f.notes(&format!(
            "mkdir -p src && cat > src/cli.js <<'EOF'\n{first}EOF"
        )),
        [note("cli.js", false, first)]
    );
    let more = "const port = process.env.TODO_PORT ?? '3000';\nconsole.log(port);\n";
    assert_eq!(
        f.notes(&format!("cd src && cat >> cli.js <<'EOF'\n{more}EOF")),
        [note("cli.js", true, more)]
    );
    let plan = "# Launch plan\n- Tomas: update the banner\n- Priya: send the newsletter\n";
    let count = "from pathlib import Path\nlines = Path('NOTES.md').read_text().splitlines()\ncount = sum(line.startswith('- ') for line in lines)\nassert count == 2\nprint('actions', count)";
    assert_eq!(
        f.notes(&format!(
            "cat > NOTES.md <<'EOF'\n{plan}EOF\npython3 - <<'PY'\n{count}\nPY"
        )),
        [note("NOTES.md", false, plan)]
    );
}

#[test]
fn a_program_typed_after_a_data_note_is_read_with_it() {
    let f = fixture();
    let command = "cat > rows.csv <<'EOF'\na,b\nEOF\npython3 - <<'PY'\nprint(open('rows.csv').read())\nPY\nhead -1 rows.csv";
    assert_eq!(f.notes(command), [note("rows.csv", false, "a,b\n")]);
    for command in [
        // The text could be code the program loads.
        "cat > rows.py <<'EOF'\nx = 1\nEOF\npython3 - <<'PY'\nimport rows\nPY",
        "cat > rows.txt <<'EOF'\nx = 1\nEOF\ncp rows.txt rows.py; python3 - <<'PY'\nimport rows\nPY",
        "cat > rows.txt <<'EOF'\nx = 1\nEOF\nmv rows.txt rows.py\npython3 - <<'PY'\nimport rows\nPY",
        "cat > rows.txt <<'EOF'\nx = 1\nEOF\npython3 - <<'PY'\nimport runpy\nrunpy.run_path('rows.txt')\nPY",
    ] {
        assert!(f.read(command).is_none(), "{command}");
    }
}

#[test]
fn nothing_that_loads_project_files_starts_after_a_note() {
    let f = fixture();
    for command in [
        "cat > gen.py <<'EOF'\nprint(1)\nEOF\npython3 gen.py",
        "cat > notes.md <<'EOF'\nx\nEOF\npython3 test_calc.py",
        "cat > notes.md <<'EOF'\nx\nEOF\npython3 -m pytest -q",
        "cat > package.json <<'EOF'\n{}\nEOF\nnpm test",
        "cat > notes.md <<'EOF' && python3 test_calc.py\nx\nEOF",
    ] {
        assert!(f.read(command).is_none(), "{command}");
    }
}

/// A note is read as data, never as code, so a program that could turn it into
/// a module keeps its review.
#[test]
fn a_program_that_could_run_the_note_is_not_read() {
    let f = fixture();
    let after = |program: &str| {
        f.read(&format!(
            "cat > rows.csv <<'EOF'\nx = 1\nEOF\npython3 - <<'PY'\n{program}\nPY"
        ))
    };
    for program in [
        "open('rows.py', 'w').write(open('rows.csv').read())\nimport rows",
        "from pathlib import Path\nPath('rows.py').write_text(Path('rows.csv').read_text())\nimport rows",
        "import shutil\nshutil.copy('rows.csv', 'rows.py')\nimport rows",
        "import os\nos.rename('rows.csv', 'rows.py')\nimport rows",
        "import os\nos.symlink('rows.csv', 'rows.py')\nfrom rows import x",
        "from pathlib import Path\nPath('rows.csv').rename('rows.py')\nimport rows",
        "import shutil\nshutil.copy('rows.csv', 'rows.py')\n__import__('rows')",
        "eval(open('rows.csv').read())",
        "exec(open('rows.csv').read())",
        "run = compile(open('rows.csv').read(), 'rows', 'exec')",
        "compile(open('rows.csv').read(), 'rows', 'single')",
        "import builtins\nbuiltins.compile(open('rows.csv').read(), 'rows', 'single')",
        "print.__self__.compile(open('rows.csv').read(), 'rows', 'single')",
        "import timeit\ntimeit.timeit(open('rows.csv').read(), number=1)",
        "from cProfile import run\nrun(open('rows.csv').read())",
        "import profile\nprofile.run(open('rows.csv').read())",
        "from \\\nprofile import run\nrun(open('rows.csv').read())",
        "import \\\nprofile\nprofile.run(open('rows.csv').read())",
        "\u{ff45}xec(open('rows.csv').read())",
        "import \u{ff50}rofile as p\np.run(open('rows.csv').read())",
        "import trace\ntrace.Trace().run(open('rows.csv').read())",
        "import pdb\npdb.run(open('rows.csv').read())",
        "import json, code\ncode.InteractiveInterpreter().runsource(open('rows.csv').read())",
        "import doctest\ndoctest.testfile('rows.csv')",
        "import logging.config\nlogging.config.fileConfig('rows.csv')",
    ] {
        assert!(after(program).is_none(), "{program}");
    }
    for program in [
        "print(open('rows.csv').read())",
        "import csv\nprint(list(csv.reader(open('rows.csv'))))",
        "import re\nprint(re.compile('x').findall(open('rows.csv').read()))",
        "import json\nopen('out.json', 'w').write(json.dumps({}))",
        "code = open('rows.csv').read()\nprint('profile', len(code))",
        "total = 1 + \\\n    2\nprint('caf\u{e9}', total)",
    ] {
        assert!(after(program).is_some(), "{program}");
    }
    // Windows reads the ending of a name in any case.
    for (name, read) in [("rows.CSV", true), ("PLAN.Md", true), ("rows.PY", false)] {
        let command = format!("cat > {name} <<'EOF'\nx = 1\nEOF\npython3 - <<'PY'\nprint(1)\nPY");
        assert_eq!(f.read(&command).is_some(), read, "{command}");
    }
}

#[test]
fn a_place_no_file_step_may_write_is_not_read() {
    let f = fixture();
    for target in [
        "../notes.md",
        "docs/../../notes.md",
        ".git/config",
        ".github/notes.md",
        ".env.local",
        "$OUT",
        "'notes.md'",
        "~/notes.md",
        "/dev/null",
        "&2",
    ] {
        let command = format!("cat > {target} <<'EOF'\nx\nEOF");
        assert!(f.read(&command).is_none(), "{command}");
    }
}

/// Each of these means something else to the shell than a note: the lines
/// would run, or the text would be changed first.
#[test]
fn a_text_the_shell_reads_another_way_is_not_a_note() {
    let f = fixture();
    for command in [
        "cat > n.md <<EOF\n$(id)\nEOF",
        "cat > n.md <<-'EOF'\n\tx\n\tEOF",
        "cat > n.md <<\\EOF\nx\nEOF",
        "cat > n.md <<<'EOF'\nx\nEOF",
        "cat > n.md <<'EOF'\nno end",
        "cat > n.md <<'EOF'\nx\nEOF ",
        "# cat > n.md <<'EOF'\nrm -rf docs\nEOF",
        "ls # && cat > n.md <<'EOF'\nrm -rf docs\nEOF",
        "echo \"; cat > n.md <<'EOF'\nrm -rf docs\nEOF\"",
        "echo '\ncat > n.md <<\"EOF\"\nx\nEOF\n'",
        "cat > n.md <<'EOF' | sh\nx\nEOF",
        "cat > n.md <<'EOF' || ls\nx\nEOF",
        "cat > n.md <<'EOF' & ls\nx\nEOF",
        "cat > n.md <<'EOF' > m.md\nx\nEOF",
        "cat > n.md <<'EOF' &&\nx\nEOF",
        "cat docs/guide.md > n.md <<'EOF'\nx\nEOF",
        "sh > n.md <<'EOF'\nx\nEOF",
        "bobcat > n.md <<'EOF'\nx\nEOF",
        "for i in 1 2; do cat > n.md <<'EOF'\nx\nEOF\ndone",
        "echo __hol_guard_note_0__; cat > n.md <<'EOF'\nx\nEOF",
        "cat > n.md <<'EOF'\n__hol_guard_note_1__\nEOF",
        "cat > n.md <<'EOF'\r\nx\r\nEOF",
        // The shell takes a blank that is no space or tab into the word.
        "cat > n.md <<'EOF'\u{a0}\nx\nEOF\nrm -rf docs\nEOF\u{a0}",
        "cat > n.md\u{a0}<<'EOF'\nx\nEOF",
        "cat\u{2003}> n.md <<'EOF'\nx\nEOF",
        "cat > n.md <<'EOF'\nx\nEOF\nls\u{a0}docs",
    ] {
        assert!(f.read(command).is_none(), "{command}");
    }
}
