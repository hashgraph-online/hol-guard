//! Lists one private copy answers like the live folder, each next to a twin
//! that keeps its review.
use super::super::split_boxed;
use super::*;
use std::fs;

struct Fixture {
    _temp: tempfile::TempDir,
    home: PathBuf,
    app: PathBuf,
}

fn fixture() -> Fixture {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap().join("home");
    let app = home.join("app");
    for name in [
        "package.json",
        "notes.txt",
        "src/one.ts",
        "docs/deep/guide.md",
        "lib/deep/helper.py",
        "tools/test_report.py",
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
    /// Whether one copy runs `command`, which the step reader must take.
    fn runs(&self, command: &str) -> bool {
        let chain = split_boxed(command, &self.app, self.home.to_str());
        one_copy_runs(&chain.unwrap_or_else(|| panic!("not read: {command}")))
    }
}

#[test]
fn a_folder_an_earlier_step_moved_or_removed_is_not_entered() {
    let fixture = fixture();
    for command in [
        "mv docs guides && cd docs && ls",
        "mv docs guides && cd docs/deep && ls",
        "rm -r docs && cd docs && ls",
        "mv docs src/ && cd docs && ls",
        "cd docs/deep && rm -r ../deep; head -1 guide.md",
    ] {
        assert!(!fixture.runs(command), "{command}");
    }
    for command in [
        "mv docs guides && cd src && ls",
        "cd docs && touch new.md && ls",
        "rm notes.txt && cd docs && ls",
    ] {
        assert!(fixture.runs(command), "{command}");
    }
}

#[test]
fn a_python_program_is_not_started_after_python_code_changed() {
    let fixture = fixture();
    let start = "python3 tools/test_report.py";
    for change in [
        "echo x > helper.py",
        "echo x > tools/Helper.PY",
        "cp notes.txt tools/helper.py",
        "cp lib/deep/helper.py tools/copied.txt",
        "cp -r lib tools/lib",
        "mv lib tools/lib",
        "rm lib/deep/helper.py",
        "rm -r lib",
        "touch extra.pth",
        "echo x > src/new.txt && cp src/new.txt tools/json.py",
    ] {
        let command = format!("{change} && {start}");
        assert!(!fixture.runs(&command), "{command}");
        // The same change after the program has ended is an ordinary one.
        let command = format!("{start} && {change}");
        assert!(fixture.runs(&command), "{command}");
    }
    for change in [
        "echo x > notes.md",
        "cp -r docs guides",
        "mv docs guides",
        "rm -r docs",
        "mkdir -p out",
    ] {
        let command = format!("{change} && {start}");
        assert!(fixture.runs(&command), "{command}");
    }
}

#[test]
fn a_program_is_not_handed_a_place_outside_its_copy() {
    let fixture = fixture();
    let argument = |word: &str| {
        let mut chain = split_boxed(
            "python3 tools/test_report.py src/one.ts",
            &fixture.app,
            fixture.home.to_str(),
        )
        .unwrap();
        let Action::Run(run) = &mut chain.steps[0].action else {
            panic!("{word}");
        };
        run.arguments = vec![word.to_owned()];
        one_copy_runs(&chain)
    };
    for word in [
        "/work/app/a.txt",
        "\\\\server\\share\\a.txt",
        "C:/work/app/a.txt",
        "c:\\work\\app\\a.txt",
        "--out=/work/a.txt",
        "--out=C:/work/a.txt",
        "-oC:\\work\\a.txt",
        "LONGNA~1/a.txt",
    ] {
        assert!(!argument(word), "{word}");
    }
    for word in [
        "src/one.ts",
        "--out=src/one.ts",
        "--ratio=1:2",
        "https://example.test/a",
        "HEAD~",
    ] {
        assert!(argument(word), "{word}");
    }
}

#[test]
fn a_program_text_that_names_a_live_place_keeps_its_review() {
    for source in [
        "open('C:/work/a.txt').read()",
        "open(\"C:\\\\work\\\\a.txt\").read()",
        "open('/work/a.txt').read()",
        "open('/_work/a.txt').read()",
        "open('/.env').read()",
        "open(r'\\\\server\\share').read()",
    ] {
        assert!(source_names_a_live_place(source), "{source}");
    }
    for source in [
        "open('src/one.ts').read()",
        "print(1 / 2, 'a/b')",
        "for name in ['a']:\n    print(name)",
        "url = 'https://example.test/a'",
        "print('done:\\n')",
    ] {
        assert!(!source_names_a_live_place(source), "{source}");
    }
}
