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
    ] {
        let command = format!("{opening}\nprint(1)\nEOF");
        assert!(fixture.boxed(&command).is_none(), "{command}");
    }
    assert!(fixture.boxed("python3 -I -B src/test_one.py").is_none());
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
