use super::{split, Action, Chain, Link, Program, Run, Stderr};
use std::fs;
use std::path::{Path, PathBuf};

struct Fixture {
    _temp: tempfile::TempDir,
    home: PathBuf,
    app: PathBuf,
    other: PathBuf,
}

fn touch(path: &Path) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, "x").unwrap();
}

/// `path` as a command spells it. A canonical Windows path starts `\\?\`, which
/// no command carries, and a backslash would read as an escape.
fn spelled(path: &Path) -> String {
    let text = path.display().to_string();
    text.strip_prefix(r"\\?\")
        .unwrap_or(&text)
        .replace('\\', "/")
}

fn fixture() -> Fixture {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap().join("home");
    let app = home.join("app");
    let other = home.join("other-project");
    for root in [&app, &other] {
        touch(&root.join("package.json"));
        fs::create_dir_all(root.join(".git")).unwrap();
    }
    touch(&app.join("dashboard/package.json"));
    touch(&app.join("dashboard/node_modules/.bin/vite"));
    touch(&app.join("dashboard/node_modules/vite/bin/vite.js"));
    touch(&app.join("node_modules/jest/bin/jest.js"));
    touch(&other.join("node_modules/jest/bin/jest.js"));
    touch(&other.join("jest.config.js"));
    Fixture {
        _temp: temp,
        home,
        app,
        other,
    }
}

/// The plan of another project starts in that project, the shell in the
/// session's folder: both `cd -` and a relative first `cd` go by the shell.
#[test]
fn a_cd_in_another_projects_list_is_read_from_the_session_folder() {
    let fixture = fixture();
    let other = spelled(&fixture.other);
    fs::create_dir_all(fixture.other.join("tools")).unwrap();
    let jest = "node node_modules/jest/bin/jest.js";
    assert!(chain(&fixture, &format!("cd '{other}' && {jest}")).is_some());
    assert!(chain(
        &fixture,
        &format!("cd '{other}' && cd tools && cd - && {jest}")
    )
    .is_some());
    // Nothing to remove there, so the walk is planned as a print.
    let walk = "find . -type d -name __pycache__ -exec rm -rf {} +";
    let empty = chain(&fixture, &format!("cd '{other}' && {walk}; {jest}"))
        .expect("a walk that finds none is read beside a run");
    assert!(empty
        .steps
        .iter()
        .any(|step| matches!(step.action, Action::Print { .. })));
    let printed = format!("echo start; cd '{other}' && {jest}");
    assert!(chain(&fixture, &printed).is_some());
    for command in [
        // The first program starts in the session's folder, and the plan of
        // the other project would start it there instead.
        format!("{jest}; cd '{other}' && {jest}"),
        format!("ls; cd '{other}' && {jest}"),
        format!("{walk}; cd '{other}' && {jest}"),
        format!("cd '{other}' && cd - && {jest}"),
        format!("cd '{other}' && {jest}; cd -"),
        format!("cd tools && cd '{other}' && {jest}"),
    ] {
        assert!(chain(&fixture, &command).is_none(), "{command}");
    }
}

fn chain(fixture: &Fixture, command: &str) -> Option<Chain> {
    split(command, &fixture.app, fixture.home.to_str())
}

fn run(step: &super::Step) -> &Run {
    match &step.action {
        Action::Run(run) => run,
        other => panic!("expected a run, got {other:?}"),
    }
}

#[test]
fn a_build_then_return_to_the_root_is_two_steps_in_one_root() {
    let f = fixture();
    for (command, link, announce) in [
        (
            "cd dashboard && ./node_modules/.bin/vite build 2>&1 | tail -15 && cd ..",
            Link::And,
            false,
        ),
        (
            "cd dashboard && ./node_modules/.bin/vite build 2>&1 | tail -15; cd ..",
            Link::Then,
            false,
        ),
        (
            "cd dashboard && ./node_modules/.bin/vite build 2>&1 | tail -15 && cd -",
            Link::And,
            true,
        ),
    ] {
        let chain = chain(&f, command).unwrap_or_else(|| panic!("{command}"));
        assert_eq!(chain.root, f.app.clone(), "{command}");
        assert_eq!(chain.steps.len(), 3, "{command}");
        assert!(matches!(
            chain.steps[0].action,
            Action::Enter {
                announce: false,
                ..
            }
        ));
        let build = run(&chain.steps[1]);
        assert_eq!(build.cwd, f.app.join("dashboard"));
        assert_eq!(
            build.program,
            Program::Shim {
                tool: "vite".into()
            }
        );
        assert_eq!(build.arguments, ["build"]);
        let output = build.output.as_ref().unwrap();
        assert_eq!(
            (output.kind, output.count, output.merge_stderr),
            ("tail", 15, true)
        );
        assert_eq!(chain.steps[2].link, link, "{command}");
        match &chain.steps[2].action {
            Action::Enter {
                directory,
                announce: printed,
            } => {
                assert_eq!(directory, &f.app, "{command}");
                assert_eq!(*printed, announce, "{command}");
            }
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn a_sibling_repository_roots_the_chain_there() {
    let f = fixture();
    let other = spelled(&f.other);
    let entry = format!("{other}/node_modules/jest/bin/jest.js");
    let config = format!("{other}/jest.config.js");
    // The heap flag, the sibling's own entry and an absolute config.
    let heap = chain(
        &f,
        &format!("node --max-old-space-size=4096 {entry} --config {config}"),
    )
    .unwrap();
    assert_eq!(heap.root, f.other);
    let first = run(&heap.steps[0]);
    assert_eq!(first.cwd, f.other);
    assert_eq!(first.arguments, ["--config", "jest.config.js"]);
    match &first.program {
        Program::Node {
            runtime_arguments,
            entry,
        } => {
            assert_eq!(runtime_arguments, &["--max-old-space-size=4096"]);
            assert!(entry.ends_with("node_modules/jest/bin/jest.js") || entry.ends_with("jest.js"));
        }
        other => panic!("{other:?}"),
    }
    let bun = chain(&f, &format!("bun {entry} --config {config}")).unwrap();
    assert!(matches!(run(&bun.steps[0]).program, Program::Bun { .. }));
    // A `cd` into the sibling with a relative entry and a quiet stderr.
    let quiet = chain(
        &f,
        &format!("cd {other} && node node_modules/jest/bin/jest.js 2>/dev/null | head -40"),
    )
    .unwrap();
    assert_eq!(quiet.root, f.other);
    let jest = run(&quiet.steps[1]);
    assert_eq!(jest.stderr, Stderr::Discard);
    let output = jest.output.as_ref().unwrap();
    assert_eq!(
        (output.kind, output.count, output.merge_stderr),
        ("head", 40, false)
    );
}

#[test]
fn sequenced_runs_keep_their_own_filters_and_links() {
    let f = fixture();
    let other = spelled(&f.other);
    let chain = chain(
        &f,
        &format!(
            "cd {other} && node node_modules/jest/bin/jest.js 2>&1 | head -20; node node_modules/jest/bin/jest.js --ci 2>&1 | tail -5"
        ),
    )
    .unwrap();
    assert_eq!(chain.steps.len(), 3);
    assert_eq!(chain.steps[2].link, Link::Then);
    assert_eq!(run(&chain.steps[1]).output.as_ref().unwrap().kind, "head");
    let last = run(&chain.steps[2]);
    assert_eq!(last.arguments, ["--ci"]);
    assert_eq!(last.output.as_ref().unwrap().kind, "tail");
}

#[test]
fn a_bare_merge_and_a_pipe_chain_are_kept() {
    let f = fixture();
    let merged = chain(&f, "node node_modules/jest/bin/jest.js 2>&1").unwrap();
    assert_eq!(run(&merged.steps[0]).stderr, Stderr::Merge);
    let piped = chain(
        &f,
        "node node_modules/jest/bin/jest.js 2>&1 | grep -E fail | head -5",
    )
    .unwrap();
    let output = run(&piped.steps[0]).output.as_ref().unwrap();
    assert_eq!((output.kind, output.merge_stderr), ("pipe", true));
    assert_eq!(output.stages.len(), 2);
}

#[test]
fn shapes_the_sandbox_cannot_step_are_not_chains() {
    let f = fixture();
    let other = spelled(&f.other);
    for command in [
        // A program no step reads.
        "git status --short",
        "node scripts/build.js",
        "node -e 1",
        "python3 -c 1",
        // A program named by a path that is not the installed shim.
        "./node_modules/.bin/vite-evil build",
        "/usr/bin/node node_modules/jest/bin/jest.js",
        "C:/tools/node.exe node_modules/jest/bin/jest.js",
        // Shell syntax: substitution, redirects the sink does not apply,
        // backgrounds, or.
        "node node_modules/jest/bin/jest.js $(whoami)",
        "node node_modules/jest/bin/jest.js >> out.txt",
        "node node_modules/jest/bin/jest.js &",
        "node node_modules/jest/bin/jest.js || true",
        "node node_modules/jest/bin/jest.js && ",
        "&& node node_modules/jest/bin/jest.js",
        // A `cd` that leaves the root or has no place to go.
        "cd .. && node node_modules/jest/bin/jest.js",
        "cd missing && node node_modules/jest/bin/jest.js",
        "cd - && node node_modules/jest/bin/jest.js",
        // A `cd` a failed run would skip, with a step after it that depends on it.
        "node node_modules/jest/bin/jest.js && cd dashboard; ./node_modules/.bin/vite build",
        "cd dashboard && ./node_modules/.bin/vite build && cd ..; node node_modules/jest/bin/jest.js",
        "{ node node_modules/jest/bin/jest.js && cd dashboard; ./node_modules/.bin/vite build; }",
        // A filter the sink cannot read.
        "node node_modules/jest/bin/jest.js | xargs echo",
        // An entry outside any install.
        "node jest.config.js",
        // A heap option outside the bounds.
        "node --max-old-space-size=1 node_modules/jest/bin/jest.js",
        "node --inspect node_modules/jest/bin/jest.js",
    ] {
        assert!(chain(&f, command).is_none(), "{command}");
    }
    // A chain with nothing to run, or the home directory as its root.
    assert!(chain(&f, &format!("cd {other}")).is_none());
    assert!(split(
        "node node_modules/jest/bin/jest.js",
        &f.home,
        f.home.to_str()
    )
    .is_none());
    // No home, no sibling proof.
    assert!(split("node node_modules/jest/bin/jest.js", &f.app, None).is_none());
}

#[test]
fn a_run_may_send_its_output_to_one_file_inside_the_root() {
    let f = fixture();
    let run_js = "node node_modules/jest/bin/jest.js";
    for (command, file, stderr) in [
        (format!("{run_js} > calc.log"), "calc.log", Stderr::Keep),
        (format!("{run_js} >calc.log"), "calc.log", Stderr::Keep),
        (format!("{run_js} > ./calc.log"), "calc.log", Stderr::Keep),
        (
            format!("{run_js} > calc.log 2>&1"),
            "calc.log",
            Stderr::Merge,
        ),
        (
            format!("{run_js} > calc.log 2>/dev/null"),
            "calc.log",
            Stderr::Discard,
        ),
        (
            format!("{run_js} > dashboard/build.log"),
            "dashboard/build.log",
            Stderr::Keep,
        ),
    ] {
        let chain = chain(&f, &command).unwrap_or_else(|| panic!("{command}"));
        assert_eq!(chain.steps.len(), 1, "{command}");
        let written = run(&chain.steps[0]);
        assert_eq!(written.redirect, Some(f.app.join(file)), "{command}");
        assert_eq!(written.stderr, stderr, "{command}");
        assert!(written.output.is_none(), "{command}");
        assert!(matches!(written.program, Program::Node { .. }), "{command}");
    }
    // From a folder, a name above it still names a place inside the root.
    let chain = chain(
        &f,
        "cd dashboard && ./node_modules/.bin/vite build > ../build.log 2>&1",
    )
    .unwrap();
    assert_eq!(run(&chain.steps[1]).redirect, Some(f.app.join("build.log")));
}

#[test]
fn later_steps_read_the_file_the_run_wrote() {
    let f = fixture();
    let run_js = "node node_modules/jest/bin/jest.js";
    for (command, link, filtered) in [
        (
            format!("{run_js} > calc.log && tail -5 calc.log"),
            Link::And,
            false,
        ),
        (
            format!("{run_js} > calc.log; grep ok calc.log | grep -v warn"),
            Link::Then,
            true,
        ),
        (
            format!("{run_js} > calc.log 2>&1 && tail -5 calc.log"),
            Link::And,
            false,
        ),
    ] {
        let chain = chain(&f, &command).unwrap_or_else(|| panic!("{command}"));
        assert_eq!(chain.steps.len(), 2, "{command}");
        assert_eq!(run(&chain.steps[0]).redirect, Some(f.app.join("calc.log")));
        let reader = run(&chain.steps[1]);
        assert_eq!(chain.steps[1].link, link, "{command}");
        assert!(
            matches!(reader.program, Program::Reader { .. }),
            "{command}"
        );
        assert_eq!(reader.output.is_some(), filtered, "{command}");
        assert!(reader.redirect.is_none(), "{command}");
    }
}

#[test]
fn a_redirect_that_is_not_one_plain_file_inside_the_root_is_not_read() {
    let f = fixture();
    for folder in ["certs.key/deep", "certs/deep"] {
        fs::create_dir_all(f.app.join(folder)).unwrap();
    }
    let run_js = "node node_modules/jest/bin/jest.js";
    let outside = spelled(&f.home.join("x.log"));
    let inside = spelled(&f.app.join("calc.log"));
    let commands = [
        // A place outside the root, spelled any way.
        format!("{run_js} > ../x.log"),
        format!("{run_js} > ../../x.log"),
        format!("{run_js} > dashboard/../../x.log"),
        format!("{run_js} > {outside}"),
        format!("{run_js} > /tmp/x.log"),
        format!("{run_js} > C:/x.log"),
        format!("{run_js} > {inside}"),
        format!("{run_js} > '~/x.log'"),
        format!("{run_js} > ~/x.log"),
        format!("{run_js} > $HOME/x.log"),
        format!("{run_js} > \"$HOME/x.log\""),
        format!("{run_js} > ${{TMPDIR}}/x.log"),
        // Expansion, options, streams and devices in the name.
        format!("{run_js} > *.log"),
        format!("{run_js} > calc.log:stream"),
        format!("{run_js} > -calc.log"),
        format!("{run_js} > ''"),
        format!("{run_js} > nul"),
        format!("{run_js} > NUL.txt"),
        format!("{run_js} > dashboard/con"),
        format!("{run_js} > COM1"),
        // Git's own directory, a directory, a missing folder.
        format!("{run_js} > .git/config"),
        format!("{run_js} > .git"),
        format!("{run_js} > .GIT./config"),
        format!("{run_js} > dashboard"),
        format!("{run_js} > missing/calc.log"),
        // A name the sandbox withholds: the sink would write the live file.
        format!("{run_js} > .env"),
        format!("{run_js} > ./.ENV"),
        format!("{run_js} > .env.production"),
        format!("{run_js} > .env."),
        format!("{run_js} > dashboard/.env"),
        format!("{run_js} > .npmrc"),
        format!("{run_js} > server.key"),
        // A file in a folder with such a name.
        format!("{run_js} > certs.key/calc.log"),
        format!("{run_js} > CERTS.KEY./calc.log"),
        format!("{run_js} > certs.key/deep/calc.log"),
        // Another redirect, or one the sink does not apply.
        format!("{run_js} >> calc.log"),
        format!("{run_js} >| calc.log"),
        format!("{run_js} &> calc.log"),
        format!("{run_js} >& calc.log"),
        format!("{run_js} < calc.log"),
        format!("{run_js} > calc.log > other.log"),
        format!("{run_js} > calc.log 2> err.log"),
        format!("{run_js} > calc.log 1>&2"),
        format!("{run_js} 2>&1 > calc.log"),
        format!("{run_js} 2>/dev/null > calc.log"),
        format!("{run_js} > calc.log extra"),
        format!("{run_js} > calc.log | tail -5"),
        format!("{run_js} 2>&1 | tail -5 > calc.log"),
        format!("{run_js} >"),
        format!("{run_js} > calc.log &"),
        // A step that is not a program run.
        "echo hi > calc.log".to_owned(),
        "ls > calc.log".to_owned(),
        "grep ok package.json > calc.log".to_owned(),
        "cat package.json > calc.log".to_owned(),
        "cd dashboard > calc.log".to_owned(),
    ];
    for command in commands {
        assert!(chain(&f, &command).is_none(), "{command}");
    }
    // The same saves in a folder with an ordinary name are read.
    for target in ["certs/calc.log", "certs/deep/calc.log"] {
        let command = format!("{run_js} > {target}");
        assert!(chain(&f, &command).is_some(), "{command}");
    }
}

#[test]
fn more_steps_than_the_limit_are_refused() {
    let f = fixture();
    let one = "node node_modules/jest/bin/jest.js";
    let ok = [one; 8].join("; ");
    assert!(chain(&f, &ok).is_some());
    let too_many = [one; 9].join("; ");
    assert!(chain(&f, &too_many).is_none());
}

#[test]
fn a_git_step_is_read_by_the_planner_and_never_by_the_hook() {
    let f = fixture();
    let other = spelled(&f.other);
    let command = format!(
        "cd {other} && git status --short && node node_modules/jest/bin/jest.js 2>&1 | grep -E \"jest-cli\""
    );
    // The hook's reading does not include Git steps.
    assert!(chain(&f, &command).is_none());
    let chain = super::split_with_hosts(&command, &f.app, f.home.to_str()).unwrap();
    assert_eq!(chain.steps.len(), 3);
    let Action::Host(host) = &chain.steps[1].action else {
        panic!("expected a Git step");
    };
    assert_eq!(host.words, ["status", "--short"]);
    assert!(host.text.starts_with("cd '"), "{}", host.text);
    assert!(
        host.text.ends_with("' && git status --short"),
        "{}",
        host.text
    );
    // The text names the folder as a command would; the plan keeps the
    // canonical folder the sink checks against the chain's root.
    assert!(!host.text.contains("//?/"), "{}", host.text);
    assert!(
        host.cwd.starts_with(&chain.root),
        "{:?} {:?}",
        host.cwd,
        chain.root
    );
    assert!(matches!(chain.steps[2].action, Action::Run(_)));
}

#[test]
fn a_git_step_with_a_pipe_a_redirect_or_a_quoted_word_is_not_read() {
    let f = fixture();
    for command in [
        "git status | tee out.txt && node node_modules/jest/bin/jest.js",
        "git status | head -3 > out.txt && node node_modules/jest/bin/jest.js",
        "git status | sh && node node_modules/jest/bin/jest.js",
        "git status | grep -f patterns.txt && node node_modules/jest/bin/jest.js",
        "git status 2>err.txt | head -3 && node node_modules/jest/bin/jest.js",
        "git status > out.txt && node node_modules/jest/bin/jest.js",
        "git status 2>err.txt && node node_modules/jest/bin/jest.js",
        "git status 2>/dev/null > out.txt && node node_modules/jest/bin/jest.js",
        "git status &>/dev/null && node node_modules/jest/bin/jest.js",
        "git add -A 2>../err.txt; git log -1 --oneline",
        "git log --format='%h %s' && node node_modules/jest/bin/jest.js",
        "git && node node_modules/jest/bin/jest.js",
        "git status",
    ]
    .into_iter()
    // A POSIX re-reading drops the backslashes the Windows lexer keeps.
    .chain(
        cfg!(windows)
            .then_some(r"git -C C:\Users\me\other status && node node_modules/jest/bin/jest.js"),
    ) {
        assert!(
            super::split_with_hosts(command, &f.app, f.home.to_str()).is_none(),
            "{command}"
        );
    }
}

#[test]
fn a_git_step_ending_in_a_quiet_or_merged_stderr_is_read_without_it() {
    let f = fixture();
    for (command, expected) in [
        (
            "git add -A 2>/dev/null && node node_modules/jest/bin/jest.js",
            Stderr::Discard,
        ),
        (
            "git status --short 2>&1 && node node_modules/jest/bin/jest.js",
            Stderr::Merge,
        ),
        (
            "git status --short && node node_modules/jest/bin/jest.js",
            Stderr::Keep,
        ),
    ] {
        let read = super::split_with_hosts(command, &f.app, f.home.to_str()).unwrap();
        let Action::Host(host) = &read.steps[0].action else {
            panic!("expected a Git step: {command}");
        };
        assert_eq!(host.stderr, expected, "{command}");
        // Guard judges the step without the redirect, which opens no file.
        assert!(!host.text.contains("2>"), "{}", host.text);
        assert!(
            !host.words.iter().any(|word| word.contains('>')),
            "{command}"
        );
    }
}

#[test]
fn a_git_step_piped_into_output_filters_is_read_with_them() {
    let f = fixture();
    for (command, kind, count, merged) in [
        (
            "git status --short | tail -4 && node node_modules/jest/bin/jest.js",
            "tail",
            4,
            false,
        ),
        (
            "git status 2>/dev/null | head -3 && node node_modules/jest/bin/jest.js",
            "head",
            3,
            false,
        ),
        (
            "git log --oneline 2>&1 | head -5 && node node_modules/jest/bin/jest.js",
            "head",
            5,
            true,
        ),
    ] {
        let read = super::split_with_hosts(command, &f.app, f.home.to_str()).unwrap();
        let Action::Host(host) = &read.steps[0].action else {
            panic!("expected a Git step: {command}");
        };
        let output = host.output.as_ref().expect(command);
        assert_eq!(
            (output.kind, output.count, output.merge_stderr),
            (kind, count, merged),
            "{command}"
        );
        // Guard judges the Git command alone; the sink filters what it printed.
        assert!(!host.text.contains('|'), "{}", host.text);
        assert!(
            !host.words.iter().any(|word| word == "|" || word == kind),
            "{command}"
        );
    }
    let read = super::split_with_hosts(
        "git status --short && node node_modules/jest/bin/jest.js",
        &f.app,
        f.home.to_str(),
    )
    .unwrap();
    let Action::Host(host) = &read.steps[0].action else {
        panic!("expected a Git step");
    };
    assert!(host.output.is_none());
}

#[test]
fn a_list_of_git_steps_alone_is_read_as_host_steps() {
    let f = fixture();
    let read = super::split_with_hosts(
        "git add -A 2>/dev/null; git log -1 --oneline",
        &f.app,
        f.home.to_str(),
    )
    .unwrap();
    assert_eq!(read.steps.len(), 2);
    let hosts: Vec<(&[String], Stderr)> = read
        .steps
        .iter()
        .map(|step| match &step.action {
            Action::Host(host) => (host.words.as_slice(), host.stderr),
            other => panic!("expected a Git step, found {other:?}"),
        })
        .collect();
    assert_eq!(hosts[0].0, ["add", "-A"]);
    assert_eq!(hosts[0].1, Stderr::Discard);
    assert_eq!(hosts[1].0, ["log", "-1", "--oneline"]);
    assert_eq!(hosts[1].1, Stderr::Keep);
    assert_eq!(read.steps[1].link, Link::Then);
    // The hook's own reading still leaves the list alone, a single Git
    // command is not a list, and a list with a step that is neither Git, a
    // reader nor `cd` keeps the rules it had.
    assert!(chain(&f, "git add -A 2>/dev/null; git log -1 --oneline").is_none());
    for command in ["git log -1 --oneline", "git add -A; echo done"] {
        assert!(
            super::split_with_hosts(command, &f.app, f.home.to_str()).is_none(),
            "{command}"
        );
    }
}

#[test]
fn a_host_reader_never_carries_a_leading_at_word() {
    // An MSYS reader takes `@args` as a file of more words, which could name
    // a file outside the workspace; the host must not start it that way.
    let f = fixture();
    for command in [
        "git status; printf '%s' @args",
        "git add -A 2>/dev/null; cat @notes; git log -1",
    ] {
        let Some(read) = super::split_with_hosts(command, &f.app, f.home.to_str()) else {
            continue;
        };
        for step in &read.steps {
            if let Action::Host(host) = &step.action {
                assert!(
                    !host.words.iter().any(|word| word.starts_with('@')),
                    "{command}: {host:?}"
                );
            }
        }
    }
}

#[test]
fn the_sandboxed_part_of_a_list_keeps_everything_but_its_git_steps() {
    let command = "cd other-project && git status --short && node node_modules/jest/bin/jest.js 2>&1 | grep -E \"jest-cli\"; git log --oneline";
    assert_eq!(
        super::without_hosts(command).as_deref(),
        Some("cd other-project && node node_modules/jest/bin/jest.js 2>&1 | grep -E jest-cli")
    );
    assert_eq!(super::without_hosts("git status && git log"), None);
    // The Windows lexer keeps a backslash, so the word is quoted whole for the
    // POSIX shell that runs the sandboxed part.
    if cfg!(windows) {
        assert_eq!(
            super::without_hosts(r"git status && node C:\tools\a.js").as_deref(),
            Some(r"node 'C:\tools\a.js'")
        );
    }
    assert_eq!(
        super::without_hosts("git status && node a.js").as_deref(),
        Some("node a.js")
    );
}

#[test]
fn groups_are_read_as_the_steps_they_hold() {
    let f = fixture();
    fs::create_dir_all(f.app.join("src/lib")).unwrap();
    let dashboard = f.app.join("dashboard");
    let src = f.app.join("src");

    let subshells = chain(
        &f,
        "(cd dashboard && ./node_modules/.bin/vite build) && (cd src && ls)",
    )
    .expect("two subshells");
    let links: Vec<Link> = subshells.steps.iter().map(|step| step.link).collect();
    assert_eq!(links, [Link::First, Link::And, Link::And, Link::And]);
    assert_eq!(run(&subshells.steps[1]).cwd, dashboard);
    // The second `cd` starts from the root again: the first subshell put it back.
    assert!(
        matches!(&subshells.steps[2].action, Action::Enter { directory, .. } if *directory == src)
    );
    assert!(matches!(&subshells.steps[3].action, Action::List { directory } if *directory == src));

    let brace = chain(
        &f,
        "{ cd dashboard && ./node_modules/.bin/vite build; } && echo done",
    )
    .expect("a brace group");
    assert_eq!(run(&brace.steps[1]).cwd, dashboard);
    assert_eq!(brace.steps[2].link, Link::And);
    assert!(matches!(&brace.steps[2].action, Action::Print { text } if text == "done\n"));

    // A brace group keeps its `cd`; a subshell does not.
    let kept = chain(&f, "{ cd dashboard; } ; ./node_modules/.bin/vite build").expect("brace cd");
    assert_eq!(run(&kept.steps[1]).cwd, dashboard);
    assert!(chain(&f, "(cd dashboard) ; ./node_modules/.bin/vite build").is_none());

    let listed =
        chain(&f, "node node_modules/jest/bin/jest.js ; ls -1 src").expect("ls of a directory");
    assert!(matches!(&listed.steps[1].action, Action::List { directory } if *directory == src));
}

#[test]
fn a_group_the_flat_list_would_misread_is_not_read() {
    let f = fixture();
    for command in [
        // `a && { b; c; }` leaves `c` out when `a` fails; the flat list would not.
        "node node_modules/jest/bin/jest.js && { cd dashboard; ./node_modules/.bin/vite build; }",
        "node node_modules/jest/bin/jest.js && (cd dashboard; ./node_modules/.bin/vite build)",
        "node node_modules/jest/bin/jest.js && ( (cd dashboard; ./node_modules/.bin/vite build) )",
        // Unbalanced, empty or misplaced edges.
        "(cd dashboard && ./node_modules/.bin/vite build",
        "cd dashboard && ./node_modules/.bin/vite build)",
        "{ cd dashboard && ./node_modules/.bin/vite build }",
        "{ cd dashboard && ./node_modules/.bin/vite build; ) ",
        "() ; node node_modules/jest/bin/jest.js",
        "(node node_modules/jest/bin/jest.js) node node_modules/jest/bin/jest.js",
        "((((( node node_modules/jest/bin/jest.js )))))",
        // An echo or ls the sink cannot answer itself.
        "node node_modules/jest/bin/jest.js && echo -n done",
        "node node_modules/jest/bin/jest.js && echo $HOME",
        "node node_modules/jest/bin/jest.js && echo *",
        "node node_modules/jest/bin/jest.js && ls ..",
        // Nothing to run.
        "(cd dashboard && ls)",
        // A quoted or escaped brace is a command name, not a group keyword.
        "\"{\" node node_modules/jest/bin/jest.js; \"}\"",
        "'{' node node_modules/jest/bin/jest.js; '}'",
        "{ node node_modules/jest/bin/jest.js; \"}\"",
        "{ node node_modules/jest/bin/jest.js; \\}",
        // A subshell that enters a sibling puts the workspace back when it
        // ends, so the step after it is not the sibling's.
        "(cd ../other-project && node node_modules/jest/bin/jest.js) ; node node_modules/jest/bin/jest.js",
    ] {
        assert!(chain(&f, command).is_none(), "{command}");
    }
}

fn python(step: &super::Step) -> (&str, &[String], &str, &[(String, String)]) {
    match &run(step).program {
        Program::Python {
            interpreter,
            runtime_arguments,
            source,
            environment,
            ..
        } => (interpreter, runtime_arguments, source, environment),
        other => panic!("expected a Python run, got {other:?}"),
    }
}

#[test]
fn a_python_heredoc_is_one_python_run_from_the_workspace() {
    let fixture = fixture();
    let heredoc = chain(
        &fixture,
        "TZ=UTC python3 - <<'PY'\nimport json\nprint(json.dumps({'tz': 'UTC'}))\nPY",
    )
    .expect("heredoc chain");
    assert_eq!(heredoc.root, fixture.app);
    assert_eq!(heredoc.steps.len(), 1);
    assert_eq!(run(&heredoc.steps[0]).cwd, fixture.app);
    let (interpreter, flags, source, environment) = python(&heredoc.steps[0]);
    assert_eq!(interpreter, "python3");
    assert!(flags.is_empty());
    assert_eq!(source, "import json\nprint(json.dumps({'tz': 'UTC'}))");
    assert_eq!(environment, [("TZ".to_owned(), "UTC".to_owned())]);

    // An import path inside the workspace is read: the runner resolves it in
    // the private copy.
    let imports =
        chain(&fixture, "PYTHONPATH=src python3 - <<'PY'\nimport json\nPY").expect("imports");
    assert_eq!(
        python(&imports.steps[0]).3,
        [("PYTHONPATH".to_owned(), "src".to_owned())]
    );

    let isolated = chain(&fixture, "python3 -I - <<'EOF'\nprint('a')\nEOF").expect("isolated");
    assert_eq!(python(&isolated.steps[0]).1, ["-I".to_owned()]);
}

#[test]
fn a_python_heredoc_carries_the_harmless_settings_in_front_of_it() {
    let fixture = fixture();
    for (settings, carried) in [
        ("PYTHONHASHSEED=0", vec![("PYTHONHASHSEED", "0")]),
        (
            "PYTHONHASHSEED=random PORT=3000",
            vec![("PYTHONHASHSEED", "random"), ("PORT", "3000")],
        ),
        ("SAMPLE_MODE=quick", vec![("SAMPLE_MODE", "quick")]),
        // Quotes around a plain value change nothing.
        ("SAMPLE_MODE=\"quick\"", vec![("SAMPLE_MODE", "quick")]),
        (
            "PYTHONHASHSEED='0' TZ=UTC timeout 30",
            vec![("PYTHONHASHSEED", "0"), ("TZ", "UTC")],
        ),
        // The last value of a repeated name is the one the shell hands on.
        ("TZ=UTC TZ=Europe/Paris", vec![("TZ", "Europe/Paris")]),
        ("PYTHONPATH=src PYTHONPATH=lib", vec![("PYTHONPATH", "lib")]),
    ] {
        let command = format!("{settings} python3 - <<'PY'\nprint(1)\nPY");
        let read = chain(&fixture, &command).unwrap_or_else(|| panic!("not read: {command}"));
        let carried: Vec<_> = carried
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
            .collect();
        assert_eq!(python(&read.steps[0]).3, carried, "{command}");
    }
    for settings in [
        "PYTHONHASHSEED=x",
        "PYTHONSTARTUP=a.py",
        "PATH=src",
        "TEMP=src",
        "SAMPLE_MODE=/etc/hosts",
        "SAMPLE_MODE=../up",
        "TZ=UTC tz=UTC",
        "SAMPLE_MODE=\"$HOME\"",
        "SAMPLE_MODE=\"a b\"",
        "SAMPLE_MODE=\"qu\"ick",
        "PYTHONSTARTUP=\"a.py\"",
        "PYTHONPATH=\"../lib\"",
    ] {
        let command = format!("{settings} python3 - <<'PY'\nprint(1)\nPY");
        assert_eq!(chain(&fixture, &command), None, "{command}");
    }
}

#[test]
fn a_python_heredoc_with_other_settings_or_flags_is_not_read() {
    let fixture = fixture();
    for command in [
        // Settings that change what the interpreter loads from outside the
        // workspace, or where Windows finds programs, stay with the command's
        // own review.
        "PYTHONPATH=../lib python3 - <<'PY'\nprint(1)\nPY",
        "PYTHONPATH=/usr/lib python3 - <<'PY'\nprint(1)\nPY",
        "PYTHONPATH=src:/usr/lib python3 - <<'PY'\nprint(1)\nPY",
        "PYTHONPATH= python3 - <<'PY'\nprint(1)\nPY",
        "PYTHONHOME=src python3 - <<'PY'\nprint(1)\nPY",
        "SystemRoot=C:/x python3 - <<'PY'\nprint(1)\nPY",
        "timeout 30s python3 - <<'PY'\nprint(1)\nPY",
        "timeout 0 python3 - <<'PY'\nprint(1)\nPY",
        "timeout -k 5 30 python3 - <<'PY'\nprint(1)\nPY",
        "timeout 30 TZ=UTC python3 - <<'PY'\nprint(1)\nPY",
        "timeout 30 node - <<'PY'\nprint(1)\nPY",
        "nice python3 - <<'PY'\nprint(1)\nPY",
        "python3 -u -u - <<'PY'\nprint(1)\nPY",
        "python3 -m - <<'PY'\nprint(1)\nPY",
        "python3 -X dev - <<'PY'\nprint(1)\nPY",
        // An unquoted delimiter lets the shell expand the body.
        "python3 - <<PY\nprint('$HOME')\nPY",
        "node - <<'JS'\nconsole.log(1)\nJS",
    ] {
        assert_eq!(chain(&fixture, command), None, "{command}");
    }
}

#[test]
fn a_python_heredoc_from_the_home_directory_is_not_read() {
    let fixture = fixture();
    assert_eq!(
        split(
            "python3 - <<'PY'\nprint(1)\nPY",
            &fixture.home,
            fixture.home.to_str()
        ),
        None
    );
}

#[test]
fn a_timeout_and_unbuffered_python_heredoc_bounds_the_run() {
    let fixture = fixture();
    let heredoc = chain(
        &fixture,
        "TZ=UTC timeout 30 python3 -u - <<'PY'\nprint('ok')\nPY",
    )
    .expect("timeout heredoc");
    let Program::Python {
        runtime_arguments,
        environment,
        timeout_seconds,
        ..
    } = &run(&heredoc.steps[0]).program
    else {
        panic!("expected a Python run");
    };
    assert_eq!(runtime_arguments, &["-u".to_owned()]);
    assert_eq!(*timeout_seconds, Some(30));
    assert_eq!(environment, &[("TZ".to_owned(), "UTC".to_owned())]);
    // `-I` makes Python ignore `PYTHONUNBUFFERED`, so `-u` must stay a flag.
    let isolated = chain(&fixture, "python3 -I -u - <<'PY'\nprint(1)\nPY").expect("isolated");
    assert_eq!(
        python(&isolated.steps[0]).1,
        ["-I".to_owned(), "-u".to_owned()]
    );
    assert!(chain(&fixture, "python3 -u -u - <<'PY'\nprint(1)\nPY").is_none());
}

#[test]
fn git_readers_then_a_python_heredoc_are_one_chain_with_host_steps() {
    let f = fixture();
    for (command, link, hosts) in [
        (
            "git remote -v; python3 - <<'PY'\nimport textwrap\nprint(textwrap.wrap('a-b', width=3))\nPY",
            super::Link::Then,
            1,
        ),
        (
            "git diff --check && git diff && python3 - <<'EOF'\nimport json\nprint(json.dumps(1))\nEOF",
            super::Link::And,
            2,
        ),
    ] {
        // The hook's reading leaves Git steps to the planner.
        assert!(chain(&f, command).is_none(), "{command}");
        let read = super::split_with_hosts(command, &f.app, f.home.to_str()).unwrap();
        assert_eq!(read.steps.len(), hosts + 1, "{command}");
        assert!(read.steps[..hosts]
            .iter()
            .all(|step| matches!(step.action, Action::Host(_))));
        let last = read.steps.last().unwrap();
        assert_eq!(last.link, link, "{command}");
        assert_eq!(python(last).0, "python3");
        // The sandboxed part is the heredoc alone, judged as a heredoc.
        assert_eq!(
            super::without_hosts(command).as_deref(),
            Some(&command[command.find("python3").unwrap()..])
        );
    }
}

#[test]
fn readers_beside_a_python_heredoc_run_in_the_copy_and_git_steps_are_judged_alone() {
    let f = fixture();
    fs::write(f.app.join("README.md"), "# title\n").unwrap();
    // (command, Git host steps, reader stages run in the copy, sandboxed part)
    for (command, hosts, readers, sandboxed) in [
        (
            "git status --short; sed -n '1,20p' README.md; python3 - <<'PY'\nprint(1)\nPY",
            vec!["git status --short"],
            vec![vec![vec!["sed", "-n", "1,20p", "README.md"]]],
            "sed -n 1,20p README.md ; python3 - <<'PY'\nprint(1)\nPY",
        ),
        (
            "ls -l /usr/bin/env; python3 - <<'PY'\nprint('ok')\nPY",
            vec!["ls -l /usr/bin/env"],
            vec![],
            // A reader that leaves the workspace is a host step, so it is
            // judged on its own and not with the sandboxed part.
            "python3 - <<'PY'\nprint('ok')\nPY",
        ),
        (
            "python3 - <<'EOF'\nimport json\nprint(json.dumps(1))\nEOF\nls README.md && rg -n -i 'title|name' README.md; wc -l README.md; printf 'done\\n'",
            vec!["printf 'done\\n'"],
            vec![
                vec![vec!["ls", "README.md"]],
                vec![vec!["rg", "-n", "-i", "title|name", "README.md"]],
                vec![vec!["wc", "-l", "README.md"]],
            ],
            "python3 - <<'EOF'\nimport json\nprint(json.dumps(1))\nEOF\nls README.md && rg -n -i 'title|name' README.md ; wc -l README.md",
        ),
        (
            "python3 - <<'EOF'\nprint(2)\nEOF\nrg -n -i \"title\\(|name\" README.md; printf 'done\\n'",
            vec!["printf 'done\\n'"],
            vec![
                vec![vec!["rg", "-n", "-i", "title\\(|name", "README.md"]],
            ],
            "python3 - <<'EOF'\nprint(2)\nEOF\nrg -n -i 'title\\(|name' README.md",
        ),
    ] {
        let read = super::split_with_hosts(command, &f.app, f.home.to_str()).unwrap();
        let texts: Vec<String> = read
            .steps
            .iter()
            .filter_map(|step| match &step.action {
                Action::Host(host) => Some(host.text.split_once(" && ").unwrap().1.to_owned()),
                _ => None,
            })
            .collect();
        assert_eq!(texts, hosts, "{command}");
        let stages: Vec<Vec<Vec<String>>> = read
            .steps
            .iter()
            .filter_map(|step| match &step.action {
                Action::Run(Run {
                    program: Program::Reader { stages },
                    ..
                }) => Some(stages.clone()),
                _ => None,
            })
            .collect();
        let expected: Vec<Vec<Vec<String>>> = readers
            .iter()
            .map(|reader| {
                reader
                    .iter()
                    .map(|stage| stage.iter().map(|word| (*word).to_owned()).collect())
                    .collect()
            })
            .collect();
        assert_eq!(stages, expected, "{command}");
        assert_eq!(read.steps.len(), hosts.len() + readers.len() + 1, "{command}");
        assert_eq!(super::without_hosts(command).as_deref(), Some(sandboxed), "{command}");
        // With no Git step, the hook reads the whole list as one sandboxed run.
        assert_eq!(chain(&f, command).is_some(), hosts.is_empty(), "{command}");
    }
}

#[test]
fn a_heredoc_followed_by_lines_is_read_only_when_each_line_stands_alone() {
    let f = fixture();
    for command in [
        // A quote that runs on to the next line.
        "python3 - <<'EOF'\nprint(1)\nEOF\nrg 'a\nb' README.md",
        // A line continued onto the next.
        "python3 - <<'EOF'\nprint(1)\nEOF\nwc -l \\\nREADME.md",
        // A second heredoc.
        "python3 - <<'EOF'\nprint(1)\nEOF\ncat <<'X'\nhi\nX",
        // A program that is not a reader.
        "python3 - <<'EOF'\nprint(1)\nEOF\ncurl https://example.com",
        // A redirect.
        "python3 - <<'EOF'\nprint(1)\nEOF\ncat README.md > out.txt",
    ] {
        assert!(
            super::split_with_hosts(command, &f.app, f.home.to_str()).is_none(),
            "{command}"
        );
    }
}

#[test]
fn an_echo_then_a_python_heredoc_is_read_by_the_hook() {
    let f = fixture();
    let command = "echo start && python3 - <<'PY'\nprint(1)\nPY";
    let read = chain(&f, command).unwrap();
    assert_eq!(read.steps.len(), 2);
    assert!(matches!(read.steps[0].action, Action::Print { .. }));
    assert_eq!(read.steps[1].link, super::Link::And);
    assert_eq!(
        super::without_hosts(command).as_deref(),
        Some("echo start && python3 - <<'PY'\nprint(1)\nPY")
    );
}

#[test]
fn a_list_that_quotes_its_separator_before_a_heredoc_is_not_read() {
    let f = fixture();
    fs::create_dir_all(f.app.join("src")).unwrap();
    for command in [
        // The separator sits inside a quote the list never closes.
        "echo 'a; python3 - <<'PY'\nprint(1)\nPY",
        // A heredoc that does not end the command.
        "git status; python3 - <<'PY'\nprint(1)\nPY\nnode a.js",
        // Something the planner cannot run before the heredoc.
        "curl https://example.com; python3 - <<'PY'\nprint(1)\nPY",
    ] {
        assert!(
            super::split_with_hosts(command, &f.app, f.home.to_str()).is_none(),
            "{command}"
        );
    }
}

#[test]
fn a_remove_step_names_entries_inside_the_root() {
    let f = fixture();
    touch(&f.app.join("docs/notes.md"));
    touch(&f.app.join("dashboard/dist/index.html"));
    let note = chain(&f, "rm docs/notes.md && echo removed").expect("a file removal is read");
    assert!(matches!(
        &note.steps[0].action,
        Action::Remove { paths, recursive: false, force: false } if *paths == [f.app.join("docs/notes.md")]
    ));
    assert!(matches!(&note.steps[1].action, Action::Print { .. }));
    let build = chain(
        &f,
        "cd dashboard && rm -rf dist && ./node_modules/.bin/vite build 2>&1 | tail -15",
    )
    .expect("an output folder removal before a build is read");
    assert!(matches!(
        &build.steps[1].action,
        Action::Remove { paths, recursive: true, force: true } if *paths == [f.app.join("dashboard/dist")]
    ));
    // A missing entry is left to `-f` and the sink.
    assert!(chain(&f, "rm -f gone.txt").is_some());
}

#[test]
fn a_remove_step_never_reaches_past_the_root_git_or_a_link() {
    let f = fixture();
    touch(&f.app.join("docs/notes.md"));
    touch(&f.home.join("outside.md"));
    #[cfg(unix)]
    std::os::unix::fs::symlink(&f.other, f.app.join("away")).unwrap();
    let other = spelled(&f.other.join("package.json"));
    for command in [
        "rm ../outside.md",
        "rm -rf ..",
        "rm -rf .",
        "rm -rf docs/..",
        "rm -rf .git",
        "rm .git/config",
        "rm -rf .GIT",
        "rm -rf .git.",
        "rm -rf '.git '",
        "rm -rf .git./config",
        "rm docs/notes.md/.",
        "rm -rf docs/.",
        "rm docs//notes.md",
        "rm docs",
        "rm -rf docs/",
        "rm docs/*.md",
        "rm docs/notes.md -f",
        "rm -i docs/notes.md",
        "rm -- docs/notes.md",
        "rm C:notes.md",
        "rm $HOME/x",
        "rm -rf",
    ] {
        assert!(chain(&f, command).is_none(), "{command}");
    }
    assert!(chain(&f, &format!("rm {other}")).is_none());
    #[cfg(unix)]
    {
        assert!(chain(&f, "rm away").is_none());
        assert!(chain(&f, "rm -rf away/package.json").is_none());
    }
    // From inside a sub-folder, the root itself is still refused.
    assert!(chain(&f, "cd dashboard && rm -rf ..").is_none());
}

#[test]
fn a_recursive_remove_never_takes_a_nested_repository() {
    let f = fixture();
    touch(&f.app.join("dist/repo/.git/HEAD"));
    touch(&f.app.join("build/out/app.js"));
    assert!(chain(&f, "rm -rf dist").is_none());
    assert!(chain(&f, "rm -rf dist/repo").is_none());
    assert!(chain(&f, "rm -rf build").is_some());
}

#[test]
fn bun_spelled_from_home_runs_the_installed_bun() {
    let f = fixture();
    touch(&f.home.join(".bun/bin/bun.exe"));
    let installed = fs::canonicalize(f.home.join(".bun/bin/bun.exe")).unwrap();
    for command in [
        "cd dashboard && ~/.bun/bin/bun node_modules/vite/bin/vite.js build 2>&1 | tail -15",
        "~/.bun/bin/bun dashboard/node_modules/vite/bin/vite.js build",
        "cd dashboard; ~/.bun/bin/bun node_modules/vite/bin/vite.js build",
    ] {
        let chain = chain(&f, command).unwrap_or_else(|| panic!("{command}"));
        let last = run(chain.steps.last().unwrap());
        match &last.program {
            Program::Bun { entry, runtime } => {
                assert!(entry.ends_with("vite.js"), "{command}");
                assert_eq!(runtime.as_deref(), Some(installed.as_path()), "{command}");
            }
            other => panic!("{command}: {other:?}"),
        }
    }
    // A bare `bun` is still the one on `PATH`.
    let bare = chain(
        &f,
        "cd dashboard && bun node_modules/vite/bin/vite.js build",
    )
    .unwrap();
    assert!(matches!(
        run(bare.steps.last().unwrap()).program,
        Program::Bun { runtime: None, .. }
    ));
}

#[test]
fn bun_spelled_from_home_is_read_only_where_the_shell_expands_it() {
    let f = fixture();
    touch(&f.home.join(".bun/bin/bun.exe"));
    for command in [
        // Quoted, the `~` is a literal directory name.
        "cd dashboard && '~/.bun/bin/bun' node_modules/vite/bin/vite.js build",
        "cd dashboard && \"~/.bun/bin/bun\" node_modules/vite/bin/vite.js build",
        // Not the start of a word, or not a command name.
        "cd dashboard && x~/.bun/bin/bun node_modules/vite/bin/vite.js build",
        "echo ~/.bun/bin/bun node_modules/vite/bin/vite.js",
        "cd dashboard && node node_modules/vite/bin/vite.js '&& ~/.bun/bin/bun x'",
        // Another launcher under the same directory.
        "cd dashboard && ~/.bun/bin/bunx node_modules/vite/bin/vite.js build",
        // The text already holds the character the rewrite uses.
        "cd dashboard && \u{E000}/.bun/bin/bun node_modules/vite/bin/vite.js build",
    ] {
        assert!(chain(&f, command).is_none(), "{command}");
    }
    // No home, or no Bun installed there: nothing to run.
    let command = "cd dashboard && ~/.bun/bin/bun node_modules/vite/bin/vite.js build";
    assert!(split(command, &f.app, None).is_none());
    let empty = fixture();
    assert!(chain(&empty, command).is_none());
    // A file named plain `bun` is not an image the planner can launch.
    touch(&empty.home.join(".bun/bin/bun"));
    assert!(chain(&empty, command).is_none());
}

#[test]
fn bun_spelled_from_home_reads_through_extra_spaces_and_tabs() {
    let f = fixture();
    touch(&f.home.join(".bun/bin/bun.exe"));
    for command in [
        "cd dashboard &&  ~/.bun/bin/bun node_modules/vite/bin/vite.js build",
        "cd dashboard &&\t~/.bun/bin/bun\tnode_modules/vite/bin/vite.js build",
        "  ~/.bun/bin/bun  dashboard/node_modules/vite/bin/vite.js build",
        "cd dashboard ;  ~/.bun/bin/bun node_modules/vite/bin/vite.js build",
    ] {
        assert!(chain(&f, command).is_some(), "{command:?}");
    }
    // Still not a command start without a break after the operator.
    let command = "cd dashboard &&~/.bun/bin/bun node_modules/vite/bin/vite.js build";
    assert!(chain(&f, command).is_none(), "{command}");
}

fn reader_stages(f: &Fixture, command: &str) -> Option<Vec<Vec<String>>> {
    let read = super::split_with_hosts(command, &f.app, f.home.to_str())?;
    read.steps.iter().find_map(|step| match &step.action {
        Action::Run(Run {
            program: Program::Reader { stages },
            ..
        }) => Some(stages.clone()),
        _ => None,
    })
}

#[test]
fn a_reader_reads_its_options_as_the_program_does() {
    let f = fixture();
    touch(&f.app.join("README.md"));
    let words = |stages: &[&[&str]]| -> Vec<Vec<String>> {
        stages
            .iter()
            .map(|stage| stage.iter().map(|word| (*word).to_owned()).collect())
            .collect()
    };
    // `--` ends grep's options: `-n` is the pattern and the file is checked.
    assert_eq!(
        reader_stages(&f, "grep -- -n README.md"),
        Some(words(&[&["grep", "--", "-n", "README.md"]]))
    );
    assert_eq!(reader_stages(&f, "grep -- -n ../outside.md"), None);
    // Both spellings of rg's file listing feed xargs.
    for command in [
        "rg -l title | xargs wc -l",
        "rg --files-with-matches title | xargs wc -l",
    ] {
        assert!(reader_stages(&f, command).is_some(), "{command}");
    }
    // After `-e` the word is the pattern, so grep prints lines, not names,
    // and xargs would read them as files.
    assert_eq!(
        reader_stages(&f, "grep -e -l README.md | xargs wc -l"),
        None
    );
    // A merged stderr would reach xargs in the shell; the reader cannot do
    // that, so the line keeps its review. Before a filter it still reads.
    assert_eq!(
        reader_stages(&f, "find missing 2>&1 | xargs -r wc -l | head -n 1"),
        None
    );
    assert!(reader_stages(&f, "find missing 2>&1 | head -n 1").is_some());
}

#[test]
fn lines_after_a_heredoc_may_end_in_their_own_separator() {
    let f = fixture();
    for tail in ["echo one;\necho two", "echo one\necho two"] {
        let command = format!("python3 - <<'PY'\nprint(1)\nPY\n{tail}");
        let read = super::split_with_hosts(&command, &f.app, f.home.to_str())
            .unwrap_or_else(|| panic!("{command}"));
        assert_eq!(read.steps.len(), 3, "{command}");
    }
    for tail in ["echo one\\;\necho two", "echo one;;\necho two"] {
        let command = format!("python3 - <<'PY'\nprint(1)\nPY\n{tail}");
        assert!(
            super::split_with_hosts(&command, &f.app, f.home.to_str()).is_none(),
            "{command}"
        );
    }
}

#[test]
fn a_heredoc_chain_holds_at_most_the_step_limit() {
    let f = fixture();
    let heredoc = "python3 - <<'PY'\nprint(1)\nPY";
    let echoes = |count: usize| vec!["echo ok"; count].join("; ");
    let before = |count: usize| format!("{}; {heredoc}", echoes(count));
    let after = |count: usize| format!("{heredoc}\n{}", vec!["echo ok"; count].join("\n"));
    let limit = super::MAX_STEPS;
    for command in [before(limit - 1), after(limit - 1)] {
        assert!(
            super::split_with_hosts(&command, &f.app, f.home.to_str())
                .is_some_and(|chain| chain.steps.len() == limit),
            "{command}"
        );
    }
    for command in [before(limit), after(limit)] {
        assert!(
            super::split_with_hosts(&command, &f.app, f.home.to_str()).is_none(),
            "{command}"
        );
    }
}

#[test]
fn a_run_may_keep_its_status_for_the_exit_that_ends_the_list() {
    let f = fixture();
    let command = "python3 -c 'print(1)' > out.log 2>&1; status=$?; tail -1 out.log; exit $status";
    let chain = chain(&f, command).unwrap();
    assert_eq!(chain.steps.len(), 4);
    let python = run(&chain.steps[0]);
    assert!(
        matches!(&python.program, Program::Python { source, .. } if source == "print(1)"),
        "{python:?}"
    );
    assert_eq!(python.cwd, chain.root);
    assert_eq!(python.redirect, Some(f.app.join("out.log")));
    assert_eq!(python.stderr, Stderr::Merge);
    assert_eq!(chain.steps[1].link, Link::Then);
    assert_eq!(chain.steps[1].action, Action::SaveStatus);
    assert!(matches!(
        run(&chain.steps[2]).program,
        Program::Reader { .. }
    ));
    assert_eq!(chain.steps[3].link, Link::Then);
    assert_eq!(chain.steps[3].action, Action::ExitSaved);
    // Any name the save spells, with any run before it.
    let chain = chain_named(
        &f,
        "node node_modules/jest/bin/jest.js > calc.log;  code_1=$? ;tail -5 calc.log ;exit  $code_1 ",
    );
    assert_eq!(chain.steps.len(), 4);
    assert_eq!(chain.steps[3].action, Action::ExitSaved);
}

fn chain_named(f: &Fixture, command: &str) -> Chain {
    chain(f, command).unwrap_or_else(|| panic!("{command}"))
}

#[test]
fn a_saved_status_other_than_the_one_exact_shape_is_not_read() {
    let f = fixture();
    let outside = spelled(&f.home.join("x.log"));
    let python = "python3 -c 'print(1)'";
    let commands = [
        // The exit names another variable, or the save is not `$?` alone.
        format!("{python} > out.log 2>&1; status=$?; exit $OTHER"),
        format!("{python} > out.log 2>&1; status=$(whoami); exit $status"),
        format!("{python} > out.log 2>&1; status=$?x; exit $status"),
        format!("{python} > out.log 2>&1; xstatus=$?; exit $status"),
        format!("{python} > out.log 2>&1; status=$?; exit $status$status"),
        format!("{python} > out.log 2>&1; status=$?; exit $HOME"),
        // The redirect leaves the root or lands in Git's own directory.
        format!("{python} > {outside} 2>&1; status=$?; exit $status"),
        format!("{python} > ../x.log 2>&1; status=$?; exit $status"),
        format!("{python} > .git/config 2>&1; status=$?; exit $status"),
        // A Python run whose output is not taken by a file.
        "python3 -c 1; status=$?; exit $status".to_owned(),
        // The exit is not last, or not after `;`.
        format!("{python} > out.log; status=$?; exit $status; tail -1 out.log"),
        format!("{python} > out.log; status=$? && exit $status"),
        // The save is joined by `&&`, sits in a group, is quoted, is the
        // first command, or is missing.
        format!("{python} > out.log && status=$?; exit $status"),
        format!("{python} > out.log; ( status=$? ); exit $status"),
        format!("{python} > out.log; {{ status=$?; }}; exit $status"),
        format!("{python} > out.log; echo 'a; status=$?'; exit $status"),
        "status=$?; tail -1 out.log; exit $status".to_owned(),
        format!("{python} > out.log; exit $status"),
        // A comment, a second save, or the planner's own word in the text.
        format!("{python} > out.log; status=$?; tail -1 out.log # ; exit $status"),
        format!("{python} > out.log; status=$?; status=$?; exit $status"),
        format!("{python} > out.log; __hol_guard_save_status__; status=$?; exit $status"),
    ];
    for command in &commands {
        assert!(chain(&f, command).is_none(), "{command}");
    }
}

#[path = "windows_workspace_glob_tests.rs"]
mod globs;
