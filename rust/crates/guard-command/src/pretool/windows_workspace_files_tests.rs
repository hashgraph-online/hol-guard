//! What only the workspace sandbox's reading takes, each next to a twin that
//! keeps its review.
use super::super::{split, split_boxed, Step};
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
        ".git/config",
        ".env",
        "src/one.ts",
        "deep/.git/HEAD",
        "vendor/node_modules/a.js",
        "tools/report.py",
    ] {
        let path = app.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, "x").unwrap();
    }
    fs::create_dir_all(home.join("other")).unwrap();
    Fixture {
        _temp: temp,
        home,
        app,
    }
}

impl Fixture {
    fn wide(&self, command: &str) -> Option<Chain> {
        let chain = split_boxed(command, &self.app, self.home.to_str());
        assert!(
            split(command, &self.app, self.home.to_str()).is_none(),
            "the narrow reading takes {command}"
        );
        chain
    }

    fn steps(&self, command: &str) -> Vec<Action> {
        let chain = self.wide(command);
        let chain = chain.unwrap_or_else(|| panic!("not read: {command}"));
        chain.steps.into_iter().map(|step| step.action).collect()
    }

    fn at(&self, name: &str) -> PathBuf {
        python_resolved(&self.app, self.app.clone()).join(name)
    }
}

#[test]
fn plain_file_commands_become_steps() {
    let fixture = fixture();
    let one = |command: &str| {
        let steps = fixture.steps(command);
        assert_eq!(steps.len(), 1, "{command}");
        steps.into_iter().next().unwrap()
    };
    assert_eq!(
        one("mkdir -p out/nested/"),
        Action::Files(FileStep::Mkdir {
            paths: vec![fixture.at("out/nested")],
            parents: true,
        })
    );
    assert_eq!(
        one("touch src/new.ts"),
        Action::Files(FileStep::Touch {
            paths: vec![fixture.at("src/new.ts")],
        })
    );
    assert_eq!(
        one("cp src/one.ts src/two.ts"),
        Action::Files(FileStep::Copy {
            from: vec![fixture.at("src/one.ts")],
            to: fixture.at("src/two.ts"),
            recursive: false,
            folder: false,
        })
    );
    assert_eq!(
        one("mv src/one.ts tools/"),
        Action::Files(FileStep::Move {
            from: vec![fixture.at("src/one.ts")],
            to: fixture.at("tools"),
            folder: true,
        })
    );
    assert_eq!(
        one("echo ready >> notes.txt"),
        Action::Files(FileStep::Write {
            to: fixture.at("notes.txt"),
            text: "ready\n".to_owned(),
            append: true,
        })
    );
}

#[test]
fn another_place_or_spelling_is_not_read() {
    let fixture = fixture();
    let other = fixture.home.join("other").display().to_string();
    for command in [
        "touch ../other/a.txt".to_owned(),
        format!("touch {other}/a.txt"),
        "cp src/one.ts /tmp/one.ts".to_owned(),
        "cp ../other/a.ts src/a.ts".to_owned(),
        "mv src/one.ts ..".to_owned(),
        "echo x > .git/hooks/post-commit".to_owned(),
        "mkdir -p .GIT/hooks".to_owned(),
        "echo x > .git./config".to_owned(),
        "touch nul".to_owned(),
        "touch src/one.ts".to_owned(),
        "touch src/*.ts".to_owned(),
        "touch ~/a.txt".to_owned(),
        "touch C:a.txt".to_owned(),
        "touch src/one.ts:stream".to_owned(),
        "cp -a src out".to_owned(),
        "cp -l src/one.ts src/two.ts".to_owned(),
        "mv src/one.ts src/ONE.ts".to_owned(),
        "mkdir -m 777 out".to_owned(),
        "mkdir src/one.ts/below".to_owned(),
        "echo $HOME > a.txt".to_owned(),
        "echo x > a.txt 2>&1".to_owned(),
        "touch a.txt &".to_owned(),
    ] {
        assert!(fixture.wide(&command).is_none(), "{command}");
    }
}

#[cfg(unix)]
#[test]
fn a_link_on_the_way_is_not_followed() {
    let fixture = fixture();
    std::os::unix::fs::symlink(fixture.home.join("other"), fixture.app.join("away")).unwrap();
    for command in [
        "touch away/a.txt",
        "echo x > away",
        "cp src/one.ts away/one.ts",
        "mkdir -p away/deep",
    ] {
        assert!(fixture.wide(command).is_none(), "{command}");
    }
}

/// The second name may be one the hook would stop, which this one hides.
#[test]
fn a_file_with_a_second_name_is_not_read() {
    let fixture = fixture();
    fs::create_dir_all(fixture.app.join("aliases")).unwrap();
    fs::hard_link(
        fixture.app.join(".env"),
        fixture.app.join("aliases/linked.txt"),
    )
    .unwrap();
    for command in [
        "mv aliases/linked.txt aliases/renamed.txt",
        "cp aliases/linked.txt made.txt",
        "cp src/one.ts aliases/linked.txt",
        "echo x >> aliases/linked.txt",
    ] {
        assert!(fixture.wide(command).is_none(), "{command}");
    }
    for command in ["cp -r aliases copy", "mv aliases moved"] {
        let steps = fixture.steps(command);
        let [Action::Files(step)] = steps.as_slice() else {
            panic!("{command}");
        };
        assert!(!step.fits(&|_| true), "{command}");
    }
}

#[test]
fn a_hidden_name_a_tool_reads_as_settings_is_not_written() {
    let fixture = fixture();
    for command in [
        "cp -r src .claude",
        "mv src .vscode",
        "mkdir -p .husky",
        "touch .editorconfig",
        "echo x > src/.eslintrc",
        "mkdir -p .cursor && cd .cursor && touch rules",
    ] {
        assert!(fixture.wide(command).is_none(), "{command}");
    }
    assert!(fixture.wide("cp -r src .tmp").is_some());
    fs::create_dir_all(fixture.app.join("src/.claude")).unwrap();
    let steps = fixture.steps("cp -r src lib");
    let [Action::Files(step)] = steps.as_slice() else {
        panic!("{steps:?}");
    };
    assert!(!step.fits(&|_| true));
}

#[test]
fn a_tree_is_carried_only_when_the_copy_holds_all_of_it() {
    let fixture = fixture();
    let fits = |command: &str| {
        // A name no step may write is not read at all.
        let Some(chain) = fixture.wide(command) else {
            return false;
        };
        let [Step {
            action: Action::Files(step),
            ..
        }] = chain.steps.as_slice()
        else {
            panic!("{command}");
        };
        step.fits(&|path| {
            let path = path.to_string_lossy();
            !path.contains("node_modules") && !path.contains(".env")
        })
    };
    assert!(fits("cp -r src copy"));
    assert!(fits("mv src moved"));
    for command in [
        "cp -r vendor copy",
        "mv vendor moved",
        "cp -r deep copy",
        "mv deep moved",
        "cp .env copy",
        "cp src/one.ts .env",
        "mv .env src",
        "echo x > .env",
        "mkdir node_modules",
    ] {
        assert!(!fits(command), "{command}");
    }
}

// A script without a test name is started only on Windows; the twin below
// that names one runs on every host.
#[cfg(windows)]
#[test]
fn a_script_takes_arguments_that_stay_below_its_folder() {
    let fixture = fixture();
    let steps = fixture.steps("python3 tools/report.py --kind short src/one.ts");
    let [Action::Run(run)] = steps.as_slice() else {
        panic!("{steps:?}");
    };
    assert_eq!(run.arguments, ["--kind", "short", "src/one.ts"]);
    for command in [
        "python3 tools/report.py ../other/a.txt",
        "python3 tools/report.py --out=../a.txt",
        "python3 tools/report.py $(cat a)",
        "python3 ../other/run.py src",
    ] {
        assert!(fixture.wide(command).is_none(), "{command}");
    }
}

// A script without a test name is started only on Windows; the twin below
// that names one runs on every host.
#[cfg(windows)]
#[test]
fn a_script_the_list_wrote_is_not_started() {
    let fixture = fixture();
    assert!(fixture
        .wide("cp src/one.ts src/two.ts && python3 tools/report.py")
        .is_some());
    for command in [
        "echo x > tools/report.py && python3 tools/report.py",
        "cp src/one.ts tools/report.py && python3 tools/report.py",
        "cp src/one.ts tools/report.py && python3 ./tools/report.py",
        "cp src/one.ts ./tools/report.py && python3 tools/./report.py",
        "cp src/one.ts tools && python3 tools/report.py",
        "mv tools old && python3 tools/report.py",
        "echo x > tools/Report.py ; python3 tools/report.py a",
        "touch tools/test_a.py && python3 -m unittest",
    ] {
        assert!(fixture.wide(command).is_none(), "{command}");
    }
}

// A script without a test name is started only on Windows; the twin below
// that names one runs on every host.
#[cfg(windows)]
#[test]
fn an_echo_prints_the_status_of_the_step_before_it() {
    let fixture = fixture();
    let steps = fixture.steps("python3 tools/report.py; echo \"rc=$? done\"");
    assert_eq!(
        steps[1],
        Action::PrintStatus {
            parts: vec!["rc=".to_owned(), " done\n".to_owned()],
        }
    );
    let steps =
        fixture.steps("for f in one two; do python3 tools/report.py $f; echo \"$f rc=$?\"; done");
    assert_eq!(steps.len(), 4);
    for command in [
        "python3 tools/report.py; echo '$?'",
        "python3 tools/report.py; echo \\$?",
        "python3 tools/report.py $?",
        "python3 tools/report.py; echo $? > rc.txt",
        "python3 tools/report.py; echo a > rc$?",
        "python3 tools/report.py; echo __hol_guard_status__ $?",
        "python3 tools/report.py; exit $?",
    ] {
        assert!(fixture.wide(command).is_none(), "{command}");
    }
}

/// The three tests above need Windows for their script; a test-named one is
/// read on every host by the same rules.
#[test]
fn a_test_named_script_is_read_by_the_same_rules_on_every_host() {
    let fixture = fixture();
    fs::write(fixture.app.join("tools/test_report.py"), "x").unwrap();
    let start = "python3 tools/test_report.py";
    let steps = fixture.steps(&format!("{start} --kind short src/one.ts"));
    let [Action::Run(run)] = steps.as_slice() else {
        panic!("{steps:?}");
    };
    assert_eq!(run.arguments, ["--kind", "short", "src/one.ts"]);
    let steps = fixture.steps(&format!("{start}; echo \"rc=$? done\""));
    assert_eq!(
        steps[1],
        Action::PrintStatus {
            parts: vec!["rc=".to_owned(), " done\n".to_owned()],
        }
    );
    let copied = format!("cp src/one.ts src/two.ts && {start}");
    assert!(fixture.wide(&copied).is_some());
    for command in [
        format!("{start} ../other/a.txt"),
        format!("{start} --out=../a.txt"),
        format!("{start} $?"),
        format!("{start}; exit $?"),
        format!("echo x > tools/test_report.py && {start}"),
        "cp src/one.ts tools/test_report.py && python3 ./tools/test_report.py".to_owned(),
        format!("cp src/one.ts tools && {start}"),
        format!("mv tools old && {start}"),
    ] {
        assert!(fixture.wide(&command).is_none(), "{command}");
    }
}

#[test]
fn a_short_name_is_not_a_file_a_step_takes() {
    let fixture = fixture();
    for command in [
        "cp NOTES~1.TXT made.txt",
        "echo x > GIT~1/config",
        "mv SRC~1 made",
        "touch NODE_M~1/a.js",
    ] {
        assert!(fixture.wide(command).is_none(), "{command}");
    }
}
