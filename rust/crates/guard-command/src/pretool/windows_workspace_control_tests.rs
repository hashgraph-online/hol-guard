use super::{split, Action, Chain, Link, Program, Run, Step};
use std::fs;
use std::path::{Path, PathBuf};

struct Fixture {
    _temp: tempfile::TempDir,
    home: PathBuf,
    app: PathBuf,
}

fn touch(path: &Path) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, "x").unwrap();
}

fn fixture() -> Fixture {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap().join("home");
    let app = home.join("app");
    touch(&app.join("package.json"));
    fs::create_dir_all(app.join(".git")).unwrap();
    touch(&app.join("dashboard/package.json"));
    touch(&app.join("dashboard/node_modules/.bin/vite"));
    touch(&app.join("dashboard/node_modules/vite/bin/vite.js"));
    touch(&app.join("node_modules/jest/bin/jest.js"));
    touch(&app.join("src/one.ts"));
    touch(&app.join("test_calc.py"));
    touch(&app.join("tests/test_edge.py"));
    touch(&app.join(".git/test_hook.py"));
    touch(&home.join("outside/file.txt"));
    Fixture {
        _temp: temp,
        home,
        app,
    }
}

fn chain(f: &Fixture, command: &str) -> Option<Chain> {
    split(command, &f.app, f.home.to_str())
}

fn run(step: &Step) -> &Run {
    match &step.action {
        Action::Run(run) => run,
        other => panic!("expected a run, got {other:?}"),
    }
}

fn shapes(chain: &Chain) -> Vec<String> {
    chain
        .steps
        .iter()
        .map(|step| match &step.action {
            Action::Enter { directory, .. } => {
                format!("cd {}", directory.file_name().unwrap().to_string_lossy())
            }
            Action::List { directory } => {
                format!("ls {}", directory.file_name().unwrap().to_string_lossy())
            }
            Action::Run(_) => "run".to_owned(),
            other => format!("{other:?}"),
        })
        .collect()
}

#[test]
fn a_loop_over_literal_words_is_its_body_once_for_each_word() {
    let f = fixture();
    for command in [
        r#"for d in dashboard src; do (cd "$d" && ls); done"#,
        r#"for d in dashboard src; do (cd $d && ls); done"#,
        r#"for d in dashboard src; do (cd "${d}" && ls); done"#,
        "for d in dashboard src ; do ( cd \"$d\" && ls ) ; done",
    ] {
        let chain = chain(&f, command).unwrap_or_else(|| panic!("{command}"));
        assert_eq!(
            shapes(&chain),
            ["cd dashboard", "ls dashboard", "cd src", "ls src"],
            "{command}"
        );
        let links: Vec<Link> = chain.steps.iter().map(|step| step.link).collect();
        // A subshell puts the directory back, so the second `cd` starts from
        // the root again and each iteration runs whatever the last did.
        assert_eq!(
            links,
            [Link::First, Link::And, Link::Then, Link::And],
            "{command}"
        );
    }
    let building = chain(
        &f,
        r#"for d in dashboard; do (cd "$d" && ./node_modules/.bin/vite build); done"#,
    )
    .expect("a loop that builds");
    assert_eq!(run(&building.steps[1]).cwd, f.app.join("dashboard"));
}

#[test]
fn a_loop_that_expands_a_word_the_shell_would_is_not_read() {
    let f = fixture();
    for command in [
        // Globs, substitutions, other variables and options in the word list.
        r#"for d in * ; do (cd "$d" && ls); done"#,
        r#"for d in dashboard/* src; do (cd "$d" && ls); done"#,
        r#"for d in $(ls) ; do (cd "$d" && ls); done"#,
        r#"for d in `ls`; do (cd "$d" && ls); done"#,
        r#"for d in $DIRS; do (cd "$d" && ls); done"#,
        r#"for d in {dashboard,src}; do (cd "$d" && ls); done"#,
        r#"for d in ~ ; do (cd "$d" && ls); done"#,
        r#"for d in ../outside; do (cd "$d" && ls); done"#,
        r#"for d in /tmp; do (cd "$d" && ls); done"#,
        r#"for d in -x; do (cd "$d" && ls); done"#,
        r#"for d in 'dashboard' src; do (cd "$d" && ls); done"#,
        r#"for d in ; do (cd "$d" && ls); done"#,
        r#"for d in a b c d e f g h i; do (cd "$d" && ls); done"#,
        // A body that names another variable or a substitution.
        r#"for d in dashboard src; do (cd "$e" && ls); done"#,
        r#"for d in dashboard src; do (cd "$dx" && ls); done"#,
        r#"for d in dashboard src; do (cd "$(echo $d)" && ls); done"#,
        r#"for d in dashboard src; do (cd "$HOME" && ls); done"#,
        r#"for d in dashboard src; do (cd '$d' && ls); done"#,
        r#"for d in dashboard src; do (cd "$d\x" && ls); done"#,
        // A step the planner does not read, or a directory it cannot enter.
        r#"for d in dashboard src; do (cd "$d" && curl example.com); done"#,
        r#"for d in dashboard missing; do (cd "$d" && ls); done"#,
        r#"for d in dashboard src; do (cd "$d" && ls) > out.txt; done"#,
        // Something after the loop, a second line, or a loop inside it.
        r#"for d in dashboard src; do (cd "$d" && ls); done; echo hi"#,
        r#"for d in dashboard src; do (cd "$d" && ls); done && echo hi"#,
        "for d in dashboard src; do\n(cd \"$d\" && ls)\ndone",
        r#"for d in dashboard src; do for e in src; do (cd "$d" && ls); done; done"#,
        r#"for d in dashboard src; do (cd "$d" && ls); break; done"#,
        r#"for d in dashboard src; do (cd "$d" && ls); done # trailing"#,
        r#"for d in dashboard src; (cd "$d" && ls); done"#,
        r#"for d in dashboard src; do (cd "$d" && ls); undone"#,
    ] {
        assert!(chain(&f, command).is_none(), "{command}");
    }
}

#[test]
fn an_if_whose_test_holds_in_the_workspace_is_its_body() {
    let f = fixture();
    let plain = chain(&f, "(cd dashboard && ./node_modules/.bin/vite build)").unwrap();
    for command in [
        "if [ -d dashboard ]; then (cd dashboard && ./node_modules/.bin/vite build); fi",
        "if [ -d dashboard ] ; then ( cd dashboard && ./node_modules/.bin/vite build ) ; fi",
    ] {
        let chain = chain(&f, command).unwrap_or_else(|| panic!("{command}"));
        assert_eq!(chain, plain, "{command}");
    }
    let file = chain(
        &f,
        "if [ -f package.json ]; then node node_modules/jest/bin/jest.js; fi",
    )
    .expect("a file test");
    assert!(matches!(run(&file.steps[0]).program, Program::Node { .. }));
}

#[test]
fn an_if_that_fails_or_leaves_the_workspace_is_not_read() {
    let f = fixture();
    let body = "(cd dashboard && ./node_modules/.bin/vite build)";
    let outside = f
        .home
        .join("outside")
        .display()
        .to_string()
        .replace('\\', "/");
    let mut commands = vec![
        // The test fails, names the wrong kind of entry, or no entry.
        format!("if [ -d missing ]; then {body}; fi"),
        format!("if [ -f dashboard ]; then {body}; fi"),
        format!("if [ -d package.json ]; then {body}; fi"),
        // The test leaves the workspace or is not one literal path.
        format!("if [ -d ../outside ]; then {body}; fi"),
        format!("if [ -d dashboard/../../outside ]; then {body}; fi"),
        format!("if [ -d {outside} ]; then {body}; fi"),
        format!("if [ -d /tmp ]; then {body}; fi"),
        format!("if [ -d ~ ]; then {body}; fi"),
        format!("if [ -d \"$HOME\" ]; then {body}; fi"),
        format!("if [ -d dash* ]; then {body}; fi"),
        format!("if [ -d $(echo dashboard) ]; then {body}; fi"),
        format!("if [ -d 'dashboard' ]; then {body}; fi"),
        // Another test, a negation, a compound test, or an else.
        format!("if [ -e dashboard ]; then {body}; fi"),
        format!("if [ ! -d dashboard ]; then {body}; fi"),
        format!("if [ -d dashboard ] && [ -d src ]; then {body}; fi"),
        format!("if [[ -d dashboard ]]; then {body}; fi"),
        format!("if test -d dashboard; then {body}; fi"),
        format!("if [ -d dashboard ]; then {body}; else {body}; fi"),
        format!("if [ -d dashboard ]; then {body}; elif [ -d src ]; then ls; fi"),
        // Something around the `if`: an earlier step could change the test.
        format!("rm -r dashboard; if [ -d dashboard ]; then {body}; fi"),
        format!("if [ -d dashboard ]; then {body}; fi; echo done"),
        format!("if [ -d dashboard ]; then {body}; fi && echo done"),
        format!("if [ -d dashboard ]; then {body}; fi # trailing"),
        format!("if [ -d dashboard ]; then {body}; fix"),
        format!("if [ -d dashboard ]; then ; fi"),
    ];
    // A link inside the workspace that leads out of it.
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(f.home.join("outside"), f.app.join("away")).unwrap();
        commands.push(format!("if [ -d away ]; then {body}; fi"));
    }
    for command in &commands {
        assert!(chain(&f, command).is_none(), "{command}");
    }
}

#[test]
fn a_workspace_python_script_run_may_send_its_output_to_a_file_and_be_read_back() {
    let f = fixture();
    for (command, link, filtered) in [
        (
            "python3 test_calc.py > calc.log && tail -5 calc.log",
            Link::And,
            false,
        ),
        (
            "python3 test_calc.py > calc.log; grep ok calc.log | grep -v warn",
            Link::Then,
            true,
        ),
    ] {
        let chain = chain(&f, command).unwrap_or_else(|| panic!("{command}"));
        assert_eq!(chain.steps.len(), 2, "{command}");
        let script = run(&chain.steps[0]);
        assert_eq!(script.redirect, Some(f.app.join("calc.log")), "{command}");
        assert_eq!(script.cwd, f.app, "{command}");
        assert!(
            matches!(
                &script.program,
                Program::PythonScript { interpreter, runtime_arguments, script: name, .. }
                    if interpreter == "python3" && runtime_arguments.is_empty() && name == "test_calc.py"
            ),
            "{command}: {:?}",
            script.program
        );
        assert!(script.arguments.is_empty(), "{command}");
        let reader = run(&chain.steps[1]);
        assert_eq!(chain.steps[1].link, link, "{command}");
        assert!(
            matches!(reader.program, Program::Reader { .. }),
            "{command}"
        );
        assert_eq!(reader.output.is_some(), filtered, "{command}");
    }
    // Interpreter flags the heredoc runs take, and a script below the root.
    for command in [
        "python3 -u test_calc.py > calc.log",
        "python -I -S test_calc.py > calc.log 2>&1",
        "python3 tests/test_edge.py > calc.log",
        // Quotes around a plain script name leave the same word.
        "python3 'test_calc.py' > calc.log",
    ] {
        assert!(chain(&f, command).is_some(), "{command}");
    }
}

#[test]
fn a_python_script_run_that_leaves_the_root_or_is_not_one_plain_file_is_not_read() {
    let f = fixture();
    let outside = f.home.join("outside/test_x.py");
    touch(&outside);
    let outside_script = outside.display().to_string().replace('\\', "/");
    let outside_log = f
        .home
        .join("x.log")
        .display()
        .to_string()
        .replace('\\', "/");
    let mut commands = vec![
        // The output leaves the root or lands in Git's own directory.
        format!("python3 test_calc.py > {outside_log}"),
        "python3 test_calc.py > ../x.log".to_owned(),
        "python3 test_calc.py > /tmp/calc.log".to_owned(),
        "python3 test_calc.py > .git/config".to_owned(),
        "python3 test_calc.py > nul".to_owned(),
        "python3 test_calc.py >> calc.log".to_owned(),
        "python3 test_calc.py > calc.log 2> err.log".to_owned(),
        // The script leaves the root, is missing, is Git's, or names a program.
        format!("python3 {outside_script} > calc.log"),
        "python3 ../test_calc.py > calc.log".to_owned(),
        "python3 /etc/test_x.py > calc.log".to_owned(),
        "python3 missing_test.py > calc.log".to_owned(),
        "python3 .git/test_hook.py > calc.log".to_owned(),
        "python3 tests > calc.log".to_owned(),
        "python3 test_calc.txt > calc.log".to_owned(),
        "python3 -- test_calc.py > calc.log".to_owned(),
        // An argument after the script, another module or flag, or an expansion.
        "python3 test_calc.py extra > calc.log".to_owned(),
        "python3 -m pytest > calc.log".to_owned(),
        "python3 -X dev test_calc.py > calc.log".to_owned(),
        "python3 -B test_calc.py > calc.log".to_owned(),
        "python3 $SCRIPT > calc.log".to_owned(),
        "python3 test_$(echo calc).py > calc.log".to_owned(),
        "python3 ~/test_calc.py > calc.log".to_owned(),
        "./python3 test_calc.py > calc.log".to_owned(),
    ];
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside, f.app.join("test_link.py")).unwrap();
        commands.push("python3 test_link.py > calc.log".to_owned());
    }
    for command in &commands {
        assert!(chain(&f, command).is_none(), "{command}");
    }
}

#[test]
fn a_heredoc_probe_then_the_standard_library_test_runner_is_two_contained_steps() {
    let f = fixture();
    let command =
        "python3 - <<'PY'\nimport os\nprint(os.path.isdir('.'))\nPY\npython3 -m unittest --help";
    let listed = chain(&f, command).unwrap_or_else(|| panic!("{command}"));
    assert_eq!(listed.steps.len(), 2, "{command}");
    assert!(
        matches!(run(&listed.steps[0]).program, Program::Python { .. }),
        "{:?}",
        run(&listed.steps[0]).program
    );
    let runner = run(&listed.steps[1]);
    assert!(
        matches!(
            &runner.program,
            Program::PythonModule { interpreter, runtime_arguments, module }
                if interpreter == "python3" && runtime_arguments.is_empty() && module == "unittest"
        ),
        "{:?}",
        runner.program
    );
    assert_eq!(runner.arguments, vec!["--help".to_owned()]);
    assert_eq!(runner.cwd, f.app);
    // Interpreter flags and the runner's own arguments are carried.
    let alone = chain(&f, "python3 -u -m unittest discover -s tests -v").unwrap();
    let runner = run(&alone.steps[0]);
    assert!(
        matches!(&runner.program, Program::PythonModule { runtime_arguments, .. } if runtime_arguments == &vec!["-u".to_owned()]),
        "{:?}",
        runner.program
    );
    assert_eq!(runner.arguments, ["discover", "-s", "tests", "-v"]);
}

#[test]
fn modules_other_than_the_standard_library_test_runner_are_not_steps() {
    let f = fixture();
    for command in [
        "python3 -m pip install requests",
        "python3 -m pip list",
        "python3 -m http.server 8000",
        "python3 -m venv .venv",
        "python3 -m pytest tests",
        "python3 -m unittest.mock",
        "python3 -m",
        "python3 - <<'PY'\nprint(1)\nPY\npython3 -m pip install requests",
        "python3 - <<'PY'\nprint(1)\nPY\npython3 -m http.server",
    ] {
        assert!(chain(&f, command).is_none(), "{command}");
    }
}
