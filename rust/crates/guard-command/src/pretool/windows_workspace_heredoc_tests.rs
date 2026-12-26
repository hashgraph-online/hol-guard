use super::{split, split_boxed, split_with_hosts, without_hosts, Action, Chain, Link, Program};
use std::fs;
use std::path::{Path, PathBuf};

struct Fixture {
    _temp: tempfile::TempDir,
    home: PathBuf,
    app: PathBuf,
    other: PathBuf,
}

fn fixture() -> Fixture {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap().join("home");
    let app = home.join("app");
    let other = home.join("other-project");
    for root in [&app, &other] {
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::create_dir_all(root.join("src/inner")).unwrap();
        for file in ["package.json", "README.md", "src/a.py", "src/notes.md"] {
            fs::write(root.join(file), "x = 1\n").unwrap();
        }
    }
    Fixture {
        _temp: temp,
        home,
        app,
        other,
    }
}

fn spelled(path: &Path) -> String {
    let text = path.display().to_string();
    text.strip_prefix(r"\\?\")
        .unwrap_or(&text)
        .replace('\\', "/")
}

fn chain(f: &Fixture, command: &str) -> Option<Chain> {
    split(command, &f.app, f.home.to_str())
}

/// Where the one Python program of `chain` stands, its link and its folder
/// below the chain's root.
fn program(chain: &Chain) -> (usize, Link, String) {
    let mut found = chain
        .steps
        .iter()
        .enumerate()
        .filter_map(|(index, step)| match &step.action {
            Action::Run(run) if matches!(run.program, Program::Python { .. }) => Some((
                index,
                step.link,
                spelled(run.cwd.strip_prefix(&chain.root).unwrap()),
            )),
            _ => None,
        });
    let one = found.next().expect("the chain runs the program");
    assert!(found.next().is_none());
    one
}

const CHECK: &str = "python3 - <<'PY'\nprint(1)\nPY";

#[test]
fn a_program_after_a_cd_starts_in_the_folder_it_enters() {
    let f = fixture();
    let (app, other) = (spelled(&f.app), spelled(&f.other));
    for (command, steps, at, link, folder) in [
        (format!("cd src && {CHECK}"), 2, 1, Link::And, "src"),
        (format!("cd src; {CHECK}"), 2, 1, Link::Then, "src"),
        (format!("cd src\n{CHECK}"), 2, 1, Link::Then, "src"),
        (format!("cd '{app}' && {CHECK}"), 2, 1, Link::And, ""),
        (format!("cd '{app}/src' && {CHECK}"), 2, 1, Link::And, "src"),
        (format!("cd '{other}' && {CHECK}"), 2, 1, Link::And, ""),
        (
            format!("cd '{other}/src' && {CHECK}"),
            2,
            1,
            Link::And,
            "src",
        ),
        (
            format!("cd src && cd inner && {CHECK}"),
            3,
            2,
            Link::And,
            "src/inner",
        ),
        (format!("cd src && cd .. && {CHECK}"), 3, 2, Link::And, ""),
        (
            format!("cd src && head -3 notes.md && {CHECK}\nhead -2 a.py; echo done"),
            5,
            2,
            Link::And,
            "src",
        ),
        (
            format!("cd '{app}'\nhead -3 README.md\n{CHECK}\nhead -2 src/a.py"),
            4,
            2,
            Link::Then,
            "",
        ),
        (
            format!(
                "cd '{app}' && PYTHONPATH=src timeout 20 python3 -u - <<'PY'\nprint(1)\nPY\necho ok"
            ),
            3,
            1,
            Link::And,
            "",
        ),
    ] {
        let read = chain(&f, &command).unwrap_or_else(|| panic!("{command}"));
        assert_eq!(read.steps.len(), steps, "{command}");
        assert_eq!(program(&read), (at, link, folder.to_owned()), "{command}");
        if let Some(next) = read.steps.get(at + 1) {
            assert_eq!(next.link, Link::Then, "{command}");
        }
        let boxed = split_boxed(&command, &f.app, f.home.to_str());
        assert_eq!(boxed.as_ref(), Some(&read), "{command}");
    }
}

#[test]
fn a_reader_after_the_program_stays_in_the_entered_folder() {
    let f = fixture();
    let read = chain(&f, &format!("cd src && {CHECK}\nhead -2 a.py")).unwrap();
    let Action::Run(run) = &read.steps[2].action else {
        panic!("{read:?}");
    };
    assert_eq!(run.cwd, f.app.join("src"));
}

#[test]
fn git_around_a_program_after_a_cd_is_judged_apart() {
    let f = fixture();
    for (command, sandboxed) in [
        (
            format!("cd src && git status --short && {CHECK}\ngit diff --stat"),
            format!("cd src && {CHECK}"),
        ),
        (
            format!("cd src && {CHECK}\ngit diff --stat; echo done"),
            format!("cd src && {CHECK}\necho done"),
        ),
        (
            format!("cd src\n{CHECK}\ngit log --oneline -3"),
            format!("cd src ; {CHECK}"),
        ),
    ] {
        assert!(chain(&f, &command).is_none(), "{command}");
        let read = split_with_hosts(&command, &f.app, f.home.to_str());
        assert!(read.is_some(), "{command}");
        assert_eq!(
            without_hosts(&command).as_deref(),
            Some(&*sandboxed),
            "{command}"
        );
        assert!(chain(&f, &sandboxed).is_some(), "{sandboxed}");
    }
}

#[test]
fn a_program_whose_folder_or_neighbours_are_uncertain_is_not_read() {
    let f = fixture();
    let outside = spelled(&f.home);
    let other = spelled(&f.other);
    for command in [
        // The folder is not one the sandbox may hold, or is not there.
        format!("cd {outside} && {CHECK}"),
        format!("cd .. && {CHECK}"),
        format!("cd / && {CHECK}"),
        format!("cd gone && {CHECK}"),
        format!("cd src/a.py && {CHECK}"),
        // A folder only the shell knows.
        format!("cd $DIR && {CHECK}"),
        format!("cd \"$DIR\" && {CHECK}"),
        format!("cd ~/app && {CHECK}"),
        format!("cd && {CHECK}"),
        format!("cd - && {CHECK}"),
        // The shell goes back to the session's folder, which the other
        // project's copy does not hold.
        format!("cd '{other}' && cd - && {CHECK}"),
        format!("cd '{other}' && head -1 README.md; cd - && {CHECK}"),
        // The shell refuses an empty command between two separators.
        format!("cd src; ; {CHECK}"),
        format!("cd src;; {CHECK}"),
        format!("cd src ; && {CHECK}"),
        // The `cd` is left out when the step before it fails, and the program
        // then runs somewhere else.
        format!("head -1 README.md && cd src; {CHECK}"),
        format!("head -1 README.md && cd src\n{CHECK}"),
        // A group ends before the program or holds it.
        format!("(cd src) && {CHECK}"),
        format!("(cd src; {CHECK}\n)"),
        format!("{{ cd src; {CHECK}\n}}"),
        // The program is one a loop or a test decides about.
        format!("for d in src; do cd $d && {CHECK}\ndone"),
        format!("if [ -d src ]; then cd src && {CHECK}\nfi"),
        format!("cd src || {CHECK}"),
        format!("cd src | {CHECK}"),
        format!("cd src & {CHECK}"),
        // The steps after the program were planned from the files before it.
        format!("cd src && {CHECK}\ncd inner"),
        format!("cd src && {CHECK}\ncd .. && head -1 README.md"),
        format!("cd src && {CHECK}\nfind . -name '*.pyc' -delete"),
        format!("cd src && {CHECK}\nhead -1 *.md"),
        // More than one program, or a list that carries on past its line.
        format!("cd src && {CHECK}\n{CHECK}"),
        format!("cd src && \\\n{CHECK}"),
        format!("cd src &&\n{CHECK}"),
        format!("cd 'src\n' && {CHECK}"),
        format!("echo 'cd src && {CHECK}"),
        // A tool the planner does not run.
        format!("cd src && curl https://example.com && {CHECK}"),
        format!("cd src && {CHECK}\ncurl https://example.com"),
        // Shell text the program's body would be expanded with.
        "cd src && python3 - <<PY\nprint('$HOME')\nPY".to_owned(),
        "cd src && python3 - <<PY\nprint(`id`)\nPY".to_owned(),
        // A place on the machine rather than in the copy.
        "cd src && python3 - <<'PY'\nprint(open('/etc/passwd').read())\nPY".to_owned(),
        // Another program in front of the interpreter.
        "cd src && node - <<'PY'\nprint(1)\nPY".to_owned(),
        format!("cd src && PATH=. {CHECK}"),
        // It would see `-c` where the shell shows it `-`.
        "cd src && python3 - <<'PY'\nimport sys\nprint(sys.argv[0])\nPY".to_owned(),
        format!("cd src && PYTHONPATH=../lib {CHECK}"),
        // Too many steps.
        format!("cd src; echo 1; echo 2; echo 3; echo 4; {CHECK}\necho 5; echo 6; echo 7"),
    ] {
        assert!(chain(&f, &command).is_none(), "{command}");
        assert!(
            split_boxed(&command, &f.app, f.home.to_str()).is_none(),
            "{command}"
        );
        assert!(
            split_with_hosts(&command, &f.app, f.home.to_str()).is_none(),
            "{command}"
        );
    }
}

/// The hook reads the code a program loads before the list runs, so a step
/// that puts other code there first keeps the review.
#[test]
fn a_program_after_a_step_that_changes_code_is_not_read() {
    let f = fixture();
    for command in [
        format!("cd src && head -1 notes.md > a.py && {CHECK}"),
        format!("cd src && cp notes.md b.py && {CHECK}"),
        format!("cd src && mv a.py b.py && {CHECK}"),
        format!("rm -rf src/inner; cd src/inner && {CHECK}"),
        // The folder the program starts in is gone by then.
        format!("cd src/inner && rm -rf ../inner; {CHECK}"),
        format!("cd src/inner && mv ../inner ../moved; {CHECK}"),
        // Another program may write the code this one loads, or the reverse.
        format!("cd src && python3 -c 'print(1)' && {CHECK}"),
        format!("cd src && python3 a.py; {CHECK}"),
        format!("cd src && {CHECK}\npython3 a.py"),
        "cd src && python3 -c \"open('made.py', 'w').write('x = 1')\" && python3 - <<'PY'\nimport made\nPY".to_owned(),
    ] {
        assert!(chain(&f, &command).is_none(), "{command}");
        assert!(
            split_boxed(&command, &f.app, f.home.to_str()).is_none(),
            "{command}"
        );
    }
}

/// A list that opens in another project is planned from that project, while
/// the shell reads a relative `cd` from the folder the session is in.
#[test]
fn a_relative_first_cd_is_read_from_the_session_folder() {
    let f = fixture();
    fs::create_dir_all(f.home.join("app/other-project/src")).unwrap();
    let session = f.app.join("src");
    let read = |command: &str| split(command, &session, f.home.to_str());
    let other = spelled(&f.other);
    let direct = read(&format!("cd '{other}' && {CHECK}")).expect("another project by its path");
    assert_eq!(program(&direct).2, "");
    for command in [
        // From the session this is `app/other-project`, from the other
        // project it is that project.
        format!("cd ../other-project && head -1 '{other}/README.md' && {CHECK}"),
        format!("cd ../other-project && {CHECK}\nhead -1 '{other}/README.md'"),
        // Only the folder the plan starts in holds this one.
        format!("cd inner/.. && head -1 '{other}/README.md' && {CHECK}"),
    ] {
        if let Some(plan) = read(&command) {
            let (_, _, folder) = program(&plan);
            assert!(
                spelled(&plan.root.join(folder)).starts_with(&spelled(&f.app)),
                "{command}: planned below another project"
            );
        }
    }
}
