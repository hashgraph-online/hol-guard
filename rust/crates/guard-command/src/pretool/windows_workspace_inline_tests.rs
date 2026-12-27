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
    let temp = tempfile::Builder::new().prefix("inline").tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap().join("home");
    let app = home.join("app");
    for name in [
        "package.json",
        ".git/config",
        "README.md",
        "test_one.py",
        "src/one.py",
        "src/test_one.py",
        "src/data.json",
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
    /// The program texts `command` runs, each with the folder it runs in.
    fn programs(&self, command: &str) -> Option<Vec<(String, String)>> {
        let chain = split_boxed(command, &self.app, self.home.to_str())?;
        Some(chain.steps.iter().filter_map(program).collect())
    }
}

/// The one program `print(1)` in `folder`, or none.
fn printed(folder: Option<&str>) -> Vec<(String, String)> {
    folder
        .map(|folder| ("print(1)".to_owned(), folder.to_owned()))
        .into_iter()
        .collect()
}

fn program(step: &Step) -> Option<(String, String)> {
    let Action::Run(run) = &step.action else {
        return None;
    };
    match &run.program {
        Program::Python { source, .. } => {
            Some((source.to_owned(), run.cwd.file_name()?.to_str()?.to_owned()))
        }
        _ => None,
    }
}

#[test]
fn a_one_line_program_in_a_list_is_read_only_for_the_sandbox() {
    let f = fixture();
    let source = "import json; print(json.dumps({'a': 1 > 0}))";
    for (command, folder) in [
        (format!("cd src && python3 -c \"{source}\""), "src"),
        (
            format!("cd src && python3 -I -c \"{source}\" | head -5"),
            "src",
        ),
        (format!("cd src; python -c \"{source}\" 2>&1; ls"), "src"),
        (format!("cat README.md && python3 -c \"{source}\""), "app"),
        (format!("mkdir -p out && python3 -c \"{source}\""), "app"),
        (
            format!("cp README.md copy.md; python3 -c \"{source}\"; cat copy.md"),
            "app",
        ),
        (
            format!("cat > n.md <<'EOF'\nhi\nEOF\npython3 -c \"{source}\""),
            "app",
        ),
    ] {
        assert!(
            split(&command, &f.app, f.home.to_str()).is_none(),
            "read without the sandbox: {command}"
        );
        assert_eq!(
            f.programs(&command),
            Some(vec![(source.to_owned(), folder.to_owned())]),
            "{command}"
        );
    }
}

#[test]
fn a_program_text_over_several_lines_is_kept_whole() {
    let f = fixture();
    let source = "import json\nfor name in ('a', 'b'):\n    print(name) # & more\n";
    assert_eq!(
        f.programs(&format!("cd src && python3 -c \"{source}\"")),
        Some(vec![(source.to_owned(), "src".to_owned())])
    );
}

#[test]
fn text_the_shell_would_change_is_not_read() {
    let f = fixture();
    for command in [
        "cd src && python3 -c \"import os; print('$HOME')\"",
        "cd src && python3 -c \"print('`id`')\"",
        "cd src && python3 -c print(1)",
        "cd src && python3 -c 'print(1)' > ../../out.txt",
        "cd src && python3 -c 'print(1)' >> out.txt",
        "cd src && python3 -c 'print(1)' < data.json",
        // Arguments and flags the program would see.
        "cd src && python3 -c 'print(1)' data.json",
        "cd src && python3 -c 'print(1)' ';' ls",
        "cd src && python3 -i -c 'print(1)'",
        "cd src && python3 -W 'a;b' -c 'print(1)'",
        "cd src && node -c 'print(1); print(2)'",
        "cd src && python3 -m 'a;b'",
        // Nothing but the program: it keeps the route it had.
        "python3 -c 'print(1)'",
        "python3 -c 'import json; print(1)' | head -5",
        // Git Bash drops a backslash outside quotes.
        r"cd src && python3 -c \pass",
        r"cd src && python3 -c 'print(1)'\n",
        // Output saved to a file, with a `;` in the text.
        "cd src && python3 -c 'import json; print(1)' > out.txt",
        "python3 -c 'import json; print(1)' > out.txt; python3 -c 'import json; print(2)' > two.txt",
        // Another folder.
        "cd .. && python3 -c 'print(1)'",
        "cd /tmp && python3 -c 'print(1)'",
    ] {
        assert_eq!(f.programs(command), None, "{command}");
    }
}

/// The program may write what another one loads, or a name a pattern or a
/// `find` of the list would reach.
#[test]
fn a_program_beside_another_one_or_a_search_of_the_folder_is_not_read() {
    let f = fixture();
    let write = "open('made.py', 'w').write('x = 1')";
    for command in [
        format!("cd src && python3 -c \"{write}\" && python3 -c 'import made'"),
        format!("cd src && python3 -c \"{write}\" && python3 test_one.py"),
        format!("python3 -c \"{write}\"; python3 test_calc.py"),
        format!("python3 -c \"{write}\"; python3 -m pytest -q test_calc.py"),
        format!("cd src && python3 -c \"{write}\" && python3 - <<'PY'\nimport made\nPY"),
        format!("python3 - <<'PY'\n{write}\nPY\npython3 -c 'import made'"),
        format!("python3 -c \"{write}\"; find . -name '*.pyc' -delete"),
        format!("python3 -c \"{write}\"; find . -name __pycache__ -prune -exec rm -rf {{}} +"),
        format!("python3 -c \"{write}\"; ls no-such-*.txt"),
        "cp README.md made.py; python3 -c 'import made; print(made)'".to_owned(),
        "mv README.md made.py; python3 -c 'import made; print(made)'".to_owned(),
        "cat README.md > made.py; python3 -c 'import made; print(made)'".to_owned(),
        "echo x > made.py; python3 -c 'import made; print(made)'".to_owned(),
        "cp -r src lib; python3 -c 'import lib.one'".to_owned(),
        "cat > n.md <<'EOF'\nhi\nEOF\npython3 -c \"import runpy; runpy.run_path('n.md')\""
            .to_owned(),
        "cat > n.md <<'EOF'\nhi\nEOF\npython3 -c \"import timeit; timeit.timeit(open('n.md').read())\""
            .to_owned(),
        "cat > made.py <<'EOF'\nx = 1\nEOF\npython3 -c 'import made'".to_owned(),
        "rm -rf src && python3 -c 'print(1)'; cd src && python3 -c 'print(2)'".to_owned(),
    ] {
        assert_eq!(f.programs(&command), None, "{command}");
    }
}

#[test]
fn a_backslash_inside_quotes_or_before_one_reaches_python_as_written() {
    let f = fixture();
    for (command, source) in [
        (r#"cd src && python3 -c "print('a\nb')""#, r"print('a\nb')"),
        (r"cd src && python3 -c 'print(1, \n)'", r"print(1, \n)"),
        (r"cd src && python3 -c 'print('\''a'\'')'", "print('a')"),
        (r#"cd src && python3 -c "print(\"a\")""#, r#"print("a")"#),
    ] {
        assert_eq!(
            f.programs(command),
            Some(vec![(source.to_owned(), "src".to_owned())]),
            "{command}"
        );
    }
}

/// Settings in front of the program, or a file that takes its output, leave
/// it the same program: it may load or write what the list does not show.
#[test]
fn a_setting_or_a_saved_output_does_not_lift_the_checks() {
    let f = fixture();
    let write = "open('made.py', 'w').write('x = 1')";
    for command in [
        "cp README.md made.py; PYTHONPATH=. python3 -c 'import made'".to_owned(),
        "cp README.md made.py; python3 -c 'import made' > one.log".to_owned(),
        format!("python3 -c \"{write}\" > one.log; python3 -c 'import made' > two.log"),
        format!("python3 -c \"{write}\" > one.log; python3 test_one.py"),
        format!("PYTHONPATH=. python3 -c \"{write}\"; python3 test_one.py"),
        format!("python3 - <<'PY'\n{write}\nPY\npython3 -c 'import made' > one.log"),
        format!("python3 -c \"{write}\" > one.log && python3 - <<'PY'\nimport made\nPY"),
    ] {
        assert_eq!(f.programs(&command), None, "{command}");
    }
    for (command, folder) in [
        ("cat README.md; python3 test_one.py", None),
        ("python3 -c 'print(1)' > one.log", Some("app")),
        ("PYTHONPATH=. python3 -c 'print(1)'", Some("app")),
        (
            "cd src && python3 -c 'print(1)' > one.log; cat data.json",
            Some("src"),
        ),
    ] {
        assert_eq!(f.programs(command), Some(printed(folder)), "{command}");
    }
}

/// The program may move or remove a folder, so none is entered after it.
#[test]
fn a_folder_is_entered_only_before_the_typed_program() {
    let f = fixture();
    let moved = "import os; os.rename('src', 'moved')";
    for command in [
        format!("python3 -c \"{moved}\"; cd src; echo done"),
        "python3 -c 'print(1)' && cd src && cat data.json".to_owned(),
        "python3 -c 'print(1)' > one.log; cd src; echo done".to_owned(),
    ] {
        assert_eq!(f.programs(&command), None, "{command}");
    }
    assert_eq!(
        f.programs("cd src && python3 -c 'print(1)'; echo done"),
        Some(printed(Some("src")))
    );
}

/// The answer of a package command that finds no project or no manifest is
/// read before the list runs. The program may write the file that changes it.
#[test]
fn a_package_answer_is_read_only_before_the_program() {
    let f = fixture();
    let made = "import json; json.dump(dict(name='made'), open('package.json', 'w'))";
    let filtered = "pnpm --filter made exec vitest run";
    let missing = "npm run build";
    let manifest = f.app.join("package.json");
    fs::write(&manifest, r#"{"name": "before"}"#).unwrap();
    for (answer, removed) in [(filtered, false), (missing, true)] {
        if removed {
            fs::remove_file(&manifest).unwrap();
        }
        for command in [
            format!("python3 -c \"{made}\"; {answer}"),
            format!("python3 -c \"{made}\" > one.log; {answer}"),
            format!("python3 - <<'PY'\n{made}\nPY\n{answer}"),
            format!("cd src && python3 - <<'PY'\n{made}\nPY\n{answer}"),
        ] {
            assert_eq!(f.programs(&command), None, "{command}");
        }
        let before = format!("{answer}; python3 -c 'print(1)'");
        assert_eq!(f.programs(&before), Some(printed(Some("app"))), "{before}");
    }
}
