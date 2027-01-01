use super::super::{split, split_boxed, Run};
use super::*;
use std::fs;
use std::path::PathBuf;

struct Fixture {
    _temp: tempfile::TempDir,
    home: PathBuf,
    app: PathBuf,
}

fn fixture() -> Fixture {
    let temp = tempfile::Builder::new()
        .prefix("opening")
        .tempdir()
        .unwrap();
    let home = temp.path().canonicalize().unwrap().join("home");
    let app = home.join("app");
    for name in [
        "package.json",
        ".git/config",
        "src/test_one.py",
        "README.md",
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
    fn boxed(&self, command: &str) -> Option<Chain> {
        split_boxed(command, &self.app, self.home.to_str())
    }

    /// The only fed or typed Python program of `command`.
    fn program(&self, command: &str) -> Run {
        let chain = self.boxed(command).unwrap_or_else(|| panic!("{command}"));
        let mut runs = chain
            .steps
            .into_iter()
            .filter_map(|step| match step.action {
                Action::Run(run) if matches!(run.program, Program::Python { .. }) => Some(run),
                _ => None,
            });
        let run = runs.next().unwrap_or_else(|| panic!("{command}"));
        assert!(runs.next().is_none(), "{command}");
        run
    }
}

fn source(run: &Run) -> (&str, &[String]) {
    match &run.program {
        Program::Python {
            source,
            runtime_arguments,
            ..
        } => (source, runtime_arguments),
        _ => unreachable!(),
    }
}

#[test]
fn a_filter_after_the_tag_reads_the_programs_output() {
    let fixture = fixture();
    for (rest, stderr, merged) in [
        (" | tail -5", Stderr::Keep, false),
        (" 2>&1 | tail -5", Stderr::Keep, true),
        (" 2>/dev/null | tail -5", Stderr::Discard, false),
        ("| tail -5", Stderr::Keep, false),
    ] {
        for tag in ["'EOF'", "\"EOF\"", "EOF"] {
            let command = format!("python3 - <<{tag}{rest}\nprint(1)\nEOF");
            let run = fixture.program(&command);
            assert_eq!(source(&run), ("print(1)", &[][..]), "{command}");
            assert_eq!(run.stderr, stderr, "{command}");
            let output = run.output.expect(&command);
            assert_eq!((output.kind, output.count), ("tail", 5), "{command}");
            assert_eq!(output.merge_stderr, merged, "{command}");
        }
    }
    let run = fixture.program("python3 - <<'EOF' 2>&1 | grep -v Warn\nprint(1)\nEOF");
    assert_eq!(run.output.unwrap().kind, "pipe");
}

#[test]
fn a_stream_setting_after_the_tag_is_kept() {
    let fixture = fixture();
    for (rest, stderr) in [("2>&1", Stderr::Merge), ("2>/dev/null", Stderr::Discard)] {
        let run = fixture.program(&format!("python3 - <<'EOF' {rest}\nprint(1)\nEOF"));
        assert_eq!(run.stderr, stderr);
        assert!(run.output.is_none() && run.redirect.is_none());
    }
}

#[test]
fn the_other_steps_of_the_list_stay_where_they_were() {
    let fixture = fixture();
    let command = "cd src && python3 -u - <<'EOF' | tail -3\nprint(1)\nEOF\necho done";
    let chain = fixture.boxed(command).unwrap();
    assert_eq!(chain.steps.len(), 3);
    assert!(matches!(chain.steps[0].action, Action::Enter { .. }));
    assert!(matches!(chain.steps[2].action, Action::Print { .. }));
    let run = fixture.program(command);
    assert_eq!(source(&run).1, ["-u"]);
    assert!(run.cwd.ends_with("src"));
    assert!(run.output.is_some());
}

#[test]
fn the_bytecode_flag_is_left_out() {
    let fixture = fixture();
    let run = fixture.program("python3 -B - <<'EOF'\nprint(1)\nEOF");
    assert_eq!(source(&run), ("print(1)", &[][..]));
    let run = fixture.program("python3 -u -B - <<'EOF' | tail -2\nprint(1)\nEOF");
    assert_eq!(source(&run).1, ["-u"]);
    let chain = fixture
        .boxed("python3 -B src/test_one.py; echo done")
        .unwrap();
    assert!(matches!(&chain.steps[0].action, Action::Run(run)
        if matches!(&run.program, Program::PythonScript { runtime_arguments, .. }
            if runtime_arguments.is_empty())));
}

#[test]
fn the_bytecode_flag_is_left_out_behind_a_module_path() {
    let fixture = fixture();
    let command = |flag: &str| format!("PYTHONPATH=src python3 {flag}src/test_one.py");
    let plain = fixture.boxed(&command("")).unwrap();
    assert_eq!(fixture.boxed(&command("-B ")), Some(plain));
    for other in ["-O ", "-I -B "] {
        assert!(fixture.boxed(&command(other)).is_none(), "{other}");
    }
}

#[test]
fn a_status_is_reported_from_a_line_of_its_own() {
    let fixture = fixture();
    let list = fixture
        .boxed("python3 src/test_one.py; echo \"rc=$?\"")
        .unwrap();
    assert!(matches!(list.steps[1].action, Action::PrintStatus { .. }));
    let lines = "python3 src/test_one.py\necho \"rc=$?\"";
    assert_eq!(fixture.boxed(lines), Some(list));
    // Each line is judged as the step it is after a `;`.
    let lines = "python3 src/test_one.py\nrm -r src\necho \"rc=$?\"";
    assert_eq!(
        fixture.boxed(lines),
        fixture.boxed(&lines.replace('\n', "; "))
    );
    for other in [
        "python3 src/test_one.py |;\necho \"rc=$?\"",
        "python3 src/test_one.py\necho \"one\n$?\"",
        "python3 src/test_one.py\nsh src/run.sh\necho \"rc=$?\"",
    ] {
        assert!(fixture.boxed(other).is_none(), "{other}");
    }
}

#[test]
fn other_openings_keep_the_review_they_had() {
    let fixture = fixture();
    for opening in [
        "python3 - <<'EOF' > out.txt",
        "python3 - <<'EOF' >> out.txt",
        "python3 - <<'EOF' | tee out.txt",
        "python3 - <<'EOF' | sh",
        "python3 - <<'EOF' | python3 -",
        "python3 - <<'EOF' | xargs rm",
        "python3 - <<'EOF' | tail -5 > out.txt",
        "python3 - <<'EOF' && rm -r src",
        "python3 - <<'EOF' ; rm -r src",
        "python3 - <<'EOF' & rm -r src",
        "python3 - <<'EOF' extra",
        "python3 - <<'EOF' < README.md",
        "python3 - <<'EOF' <<'TWO'",
        "python3 - <<'EOF' $(rm -r src)",
        "python3 - <<'EOF'x | tail -5",
        "python3 - <<-'EOF' | tail -5",
        "python3 - -B <<'EOF'",
        "python3 -I -B - <<'EOF'",
        "python3 -O -B - <<'EOF'",
        "python3 - a <<'EOF' | tail -5",
        "ruby - <<'EOF' | tail -5",
        "python3 - <<'EOF' | tail -5\r",
        "python3 - <<'EOF' | tail -5\u{a0}",
        "python3 - <<'EOF' |\u{b}tail -5",
        "python3 -B -\u{a0}<<'EOF'",
        "python3 -\u{a0}<<'EOF' | tail -5",
    ] {
        let command = format!("{opening}\nprint(1)\nEOF");
        assert!(fixture.boxed(&command).is_none(), "{command}");
    }
    assert!(fixture.boxed("python3 -I -B src/test_one.py").is_none());
    // Bash calls the program `-`, and the sandbox would call it `-c`.
    for opening in ["python3 - <<'EOF' | tail -5", "python3 -B - <<'EOF'"] {
        let command = format!("{opening}\nimport sys\nprint(sys.argv[0])\nEOF");
        assert!(fixture.boxed(&command).is_none(), "{command}");
        // A program read from its input has a file name, `<stdin>`.
        let command = format!("{opening}\nprint(__file__)\nEOF");
        assert!(fixture.boxed(&command).is_none(), "{command}");
        // It can reach that name through its own module too.
        for body in [
            "import __main__\nprint(__main__.__file__)",
            "import sys\nprint(sys.modules[__name__].__file__)",
        ] {
            let command = format!("{opening}\n{body}\nEOF");
            assert!(fixture.boxed(&command).is_none(), "{command}");
        }
        // The file of a module it loads is the same either way.
        let command = format!("{opening}\nimport json\nprint(json.__file__)\nEOF");
        assert!(fixture.boxed(&command).is_some(), "{command}");
    }
    // The shell expands a body whose tag has no quotes.
    assert!(fixture
        .boxed("python3 - <<EOF | tail -5\nprint('$HOME')\nEOF")
        .is_none());
}

#[test]
fn only_the_sandbox_reads_them() {
    let fixture = fixture();
    for command in [
        "python3 - <<'EOF' | tail -5\nprint(1)\nEOF",
        "python3 -B - <<'EOF'\nprint(1)\nEOF",
        "python3 -B src/test_one.py",
    ] {
        assert!(
            split(command, &fixture.app, fixture.home.to_str()).is_none(),
            "{command}"
        );
    }
}
