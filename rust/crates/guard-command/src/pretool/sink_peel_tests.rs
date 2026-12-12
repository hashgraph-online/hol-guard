use super::peel;
use std::path::{Path, PathBuf};

fn fixture(name: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("guard-sinkpeel-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("web")).unwrap();
    root.canonicalize().unwrap()
}

/// The peel as the sink calls it, from the workspace root with no home.
fn peeled(command: &str, workspace: &Path) -> Option<(String, PathBuf, Option<String>, u32)> {
    peel(command, workspace.to_str().unwrap(), None, None, false)
        .unwrap()
        .map(|core| {
            let kind = core.output.as_ref().map(|output| output.kind.to_owned());
            let count = core.output.as_ref().map_or(0, |output| output.count);
            (core.core, core.directory, kind, count)
        })
}

/// The directory flag's rewrite happens inside the peel, so the core the
/// sandbox runs has to carry the assignments the caller typed. A peel that
/// dropped them would run a different command from the one native authority
/// admitted: `PORT=3000` decides which port the build binds, and a build that
/// loses it answers on the default port instead.
#[test]
fn the_peeled_core_keeps_the_assignments_the_caller_typed() {
    let root = fixture("assignments");
    let web = root.join("web");
    for (command, core) in [
        (
            "PORT=3000 bun --cwd web run build",
            "PORT=3000 bun run build",
        ),
        (
            "PORT=3000 PROJECT=probe bun --cwd=web build",
            "PORT=3000 PROJECT=probe bun build",
        ),
        (
            "CI=1 LANG=C pnpm -C web run test",
            "CI=1 LANG=C pnpm run test",
        ),
        (
            "_UNDERSCORE=1 npm --prefix web run build",
            "_UNDERSCORE=1 npm run build",
        ),
        // A static value in double quotes is one word by the time the
        // program is called, so the peel carries it across unquoted.
        (
            "PORT=\"3000\" bun --cwd web run build",
            "PORT=3000 bun run build",
        ),
    ] {
        assert_eq!(
            peeled(command, &root),
            Some((core.to_owned(), web.clone(), None, 0)),
            "{command}"
        );
    }
}

/// An output filter after the manager call survives the rewrite, so the
/// sandbox still bounds what the run prints.
#[test]
fn an_output_filter_survives_the_assignments() {
    let root = fixture("filter");
    let web = root.join("web");
    assert_eq!(
        peeled("CI=1 npm --prefix web run build 2>&1 | tail -20", &root),
        Some((
            "CI=1 npm run build".to_owned(),
            web,
            Some("tail".to_owned()),
            20
        ))
    );
}

/// `PATH` is refused before the peel is reached (`path_overridden`), so the
/// sink refuses to peel past it too. Nothing is wrapped, and the whole text
/// goes to the sandbox rather than a core that silently kept a rewritten
/// executable search path.
#[test]
fn an_assignment_that_sets_the_search_path_is_not_peeled() {
    let root = fixture("path");
    for command in [
        "PATH=/tmp bun --cwd web run build",
        "PATH=/tmp:$PATH npm --prefix web run build",
        "CI=1 PATH=/tmp pnpm -C web run test",
    ] {
        assert_eq!(peeled(command, &root), None, "{command}");
    }
}

/// An assignment the peel cannot copy over as the word the source holds is
/// not peeled either: an expansion is read by the shell, so the sink does not
/// know the value the program would see. A word that is not an assignment at
/// all leaves no manager call to peel.
#[test]
fn an_assignment_the_sink_cannot_read_exactly_is_not_peeled() {
    let root = fixture("unreadable");
    for command in [
        "PORT=$OTHER bun --cwd web run build",
        "PORT=\"$OTHER\" bun --cwd web run build",
        "PORT=$(cat .port) bun --cwd web run build",
        "3PORT=3000 bun --cwd web run build",
    ] {
        assert_eq!(peeled(command, &root), None, "{command}");
    }
}

/// The labels a trailing report prints, as the sink reads them off the text.
fn reported(
    command: &str,
    workspace: &Path,
) -> (String, Option<String>, Option<String>, Option<String>) {
    let core = peel(command, workspace.to_str().unwrap(), None, None, false)
        .unwrap()
        .expect("the report wraps the command");
    let output = core.output.expect("a report describes the output");
    (
        core.core,
        output.status_label,
        output.success_label,
        output.failure_label,
    )
}

/// An agent closes a run with a line of its own. Each arm is read off the
/// text so the sink prints the one the shell would have reached, and the run
/// behind it keeps the core it would have had alone.
#[test]
fn a_trailing_report_leaves_the_core_alone_and_names_the_arm_it_prints() {
    let root = fixture("report");
    for (command, status, success, failure) in [
        ("bun run build; echo \"exit=$?\"", Some("exit="), None, None),
        ("bun run build; echo done", None, Some("done"), Some("done")),
        ("bun run build && echo PASS", None, Some("PASS"), None),
        ("bun run build || echo FAIL", None, None, Some("FAIL")),
        (
            "bun run build && echo PASS || echo FAIL",
            None,
            Some("PASS"),
            Some("FAIL"),
        ),
    ] {
        let (core, read_status, read_success, read_failure) = reported(command, &root);
        assert_eq!(core, "bun run build", "{command}");
        assert_eq!(read_status.as_deref(), status, "{command}");
        assert_eq!(read_success.as_deref(), success, "{command}");
        assert_eq!(read_failure.as_deref(), failure, "{command}");
    }
    std::fs::remove_dir_all(root).unwrap();
}

/// An agent that pipes a run into `grep` and `head` cannot read the run's own
/// status from `$?`, which the filters have replaced, so it writes
/// `${PIPESTATUS[0]}`. That is the same report, and the sink answers it with
/// the core's own status rather than the one the chain left.
#[test]
fn a_report_reading_the_first_stage_status_is_read_as_a_report() {
    let root = fixture("report-pipestatus");
    let workspace = root.to_str().unwrap();
    for command in [
        "bun run build; echo \"exit=${PIPESTATUS[0]}\"",
        "bun run build 2>&1 | grep error | head -5; echo \"exit=${PIPESTATUS[0]}\"",
    ] {
        let core = peel(command, workspace, None, None, false)
            .unwrap()
            .expect("the report wraps the command");
        assert_eq!(core.core, "bun run build", "{command}");
        let output = core.output.expect("a report describes the output");
        assert_eq!(output.status_label.as_deref(), Some("exit="), "{command}");
        assert!(output.status_from_core, "{command}");
    }
    // After `&&` or `||` the array the echo would read is its own run's, so
    // the sequenced spelling is still the only report.
    for command in [
        "bun run build && echo \"exit=${PIPESTATUS[0]}\"",
        "bun run build || echo \"exit=${PIPESTATUS[0]}\"",
    ] {
        assert_eq!(peel(command, workspace, None, None, false).unwrap(), None);
    }
    std::fs::remove_dir_all(root).unwrap();
}

/// A newline after `;`, `&&` or `||` is ordinary shell whitespace before
/// the report's echo, and must be read the same way as a horizontal blank.
#[test]
fn a_line_break_after_a_report_separator_is_preserved() {
    let root = fixture("report-newline");
    for (command, status, success, failure) in [
        (
            "bun run build;\n echo done",
            None,
            Some("done"),
            Some("done"),
        ),
        ("bun run build &&\n echo PASS", None, Some("PASS"), None),
        ("bun run build ||\n echo FAIL", None, None, Some("FAIL")),
        (
            "bun run build && echo PASS ||\n echo FAIL",
            None,
            Some("PASS"),
            Some("FAIL"),
        ),
    ] {
        let (core, read_status, read_success, read_failure) = reported(command, &root);
        assert_eq!(core, "bun run build", "{command}");
        assert_eq!(read_status.as_deref(), status, "{command}");
        assert_eq!(read_success.as_deref(), success, "{command}");
        assert_eq!(read_failure.as_deref(), failure, "{command}");
    }
    std::fs::remove_dir_all(root).unwrap();
}

/// A report rides on whatever shaping the command already carries, so the
/// filter chain and the merge it describes are read beside its labels.
#[test]
fn a_trailing_report_keeps_the_shaping_in_front_of_it() {
    let root = fixture("report-shaped");
    let core = peel(
        "bun run build 2>&1 | tail -20 && echo PASS",
        root.to_str().unwrap(),
        None,
        None,
        false,
    )
    .unwrap()
    .expect("the chain wraps the command");
    let output = core.output.expect("a filtered run describes its output");
    assert_eq!(core.core, "bun run build");
    assert_eq!(output.kind, "tail");
    assert_eq!(output.count, 20);
    assert!(output.merge_stderr);
    assert_eq!(output.success_label.as_deref(), Some("PASS"));
    assert_eq!(output.failure_label, None);
    std::fs::remove_dir_all(root).unwrap();
}

/// An operator inside an argument is text the program reads, not a step the
/// shell runs. Truncating there would hand the sandbox half a word.
#[test]
fn an_operator_inside_a_quoted_argument_is_not_a_report() {
    let root = fixture("report-quoted");
    let core = peel(
        "bun run build --name 'a && echo PASS'",
        root.to_str().unwrap(),
        None,
        None,
        false,
    )
    .unwrap();
    assert!(core.is_none(), "{core:?}");
    std::fs::remove_dir_all(root).unwrap();
}

/// `echo -n`, `-e` and `-E` are options the shell's own echo consumes rather
/// than prints. The sink would print them as a label, so the text would not
/// match what the command produces and the run keeps its review.
#[test]
fn an_echo_option_word_is_not_a_report() {
    let root = fixture("report-option");
    for command in [
        "bun run build && echo -n PASS",
        "bun run build; echo -e done",
        "bun run build || echo -E FAIL",
        "bun run build; echo -n \"exit=$?\"",
    ] {
        let core = peel(command, root.to_str().unwrap(), None, None, false).unwrap();
        assert!(core.is_none(), "{command}: {core:?}");
    }
    std::fs::remove_dir_all(root).unwrap();
}

/// A `|` inside a quoted word is text the program reads, such as a test-title
/// alternation, so the peel keeps the word and quotes it back whole. A list or
/// redirect character inside a word still refuses the peel.
#[cfg(unix)]
#[test]
fn a_quoted_alternation_survives_the_peel() {
    let root = fixture("alternation");
    let web = root.join("web");
    let cd = format!("cd {}", web.display());
    for (title, core) in [
        ("\"loads|saves\"", "bunx vitest run -t 'loads|saves'"),
        (
            "'stores the form|masks the field'",
            "bunx vitest run -t 'stores the form|masks the field'",
        ),
        ("loads\\|saves", "bunx vitest run -t 'loads|saves'"),
    ] {
        let command = format!("{cd} && bunx vitest run -t {title}");
        let (peeled_core, directory, _, _) = peeled(&command, &root).expect(&command);
        assert_eq!(peeled_core, core, "{command}");
        assert_eq!(directory, web, "{command}");
    }
    for title in ["\"a;b\"", "\"a&b\"", "\"a>b\"", "\"a<b\""] {
        let command = format!("{cd} && bunx vitest run -t {title}");
        assert!(
            peel(&command, root.to_str().unwrap(), None, None, false).is_err(),
            "{command}"
        );
    }
}

/// `find -exec` names each file with a bare `{}`. The shell expands nothing
/// in it, so the lex stays exact; a brace with something inside or beside it
/// may expand and still makes the lex inexact.
#[test]
fn a_bare_find_placeholder_lexes_exactly_and_other_braces_do_not() {
    let (tokens, exact) = super::lex("find . -type d -exec basename {} ';'").unwrap();
    assert!(exact);
    assert!(tokens.contains(&("{}".to_owned(), false)), "{tokens:?}");
    let (_, exact) = super::lex("find src -exec grep -l x {} +").unwrap();
    assert!(exact);
    for command in [
        "echo {a,b}",
        "echo {1..3}",
        "echo x{}",
        "echo {}x",
        "echo {}{}",
        "echo {,}",
    ] {
        let (_, exact) = super::lex(command).unwrap();
        assert!(!exact, "{command}");
    }
}

#[test]
fn a_merge_ending_its_command_against_the_separator_is_one_operator() {
    for (command, after) in [
        ("python3 -c 'print(1)' > out.log 2>&1; tail -1 out.log", ";"),
        ("node a.js 2>&1&& echo ok", "&&"),
    ] {
        let (tokens, exact) = super::lex(command).unwrap();
        assert!(exact, "{command}");
        let at = tokens
            .iter()
            .position(|token| token.1 && token.0 == "2>&1")
            .unwrap_or_else(|| panic!("no merge in {command}"));
        assert_eq!(tokens[at + 1], (after.to_owned(), true), "{command}");
    }
}

#[test]
fn a_merge_run_into_a_background_ampersand_or_a_word_is_not_a_merge() {
    for command in ["node a.js 2>&1& echo ok", "node a.js 2>&1x"] {
        let (tokens, _) = super::lex(command).unwrap();
        assert!(
            !tokens.iter().any(|token| token.1 && token.0 == "2>&1"),
            "{command}"
        );
    }
}

/// A pytest node id with a parameter (`::test[less]`) and a file pattern
/// (`pkg/*.py`) are globs the shell reads before pytest does. The peel used
/// to refuse any wrapped text holding one, and the sink then refused the
/// whole run, so an agent's ordinary `pytest tests/x.py::t[a] | tail` was
/// stopped. The core now carries the word the shell would pass: the one
/// matching name, or the pattern itself, quoted, when nothing matches.
#[test]
fn a_glob_word_reaches_the_core_as_the_shell_expands_it() {
    let root = fixture("globs");
    std::fs::create_dir_all(root.join("tests")).unwrap();
    std::fs::create_dir_all(root.join("pkg")).unwrap();
    for name in ["tests/test_termui.py", "pkg/b.py", "pkg/a.py", "pkg/c.txt"] {
        std::fs::write(root.join(name), "").unwrap();
    }
    for (command, core, kind, count) in [
        (
            "python -m pytest tests/test_termui.py::test_stem[less] -x -q 2>&1 | tail -3",
            "python -m pytest 'tests/test_termui.py::test_stem[less]' -x -q",
            Some("tail"),
            3,
        ),
        (
            // An option value's `~` is no assignment, so Bash keeps it.
            "python -m pytest --junit-prefix=~ pkg/a*.py | tail -3",
            "python -m pytest '--junit-prefix=~' pkg/a.py",
            Some("tail"),
            3,
        ),
        (
            "python -m pytest -q --doctest-modules pkg/a*.py 2>&1 | tail -5",
            "python -m pytest -q --doctest-modules pkg/a.py",
            Some("tail"),
            5,
        ),
        (
            // A pattern in a directory that does not exist matches nothing.
            "python -m pytest -q gone/*.py | tail -5",
            "python -m pytest -q 'gone/*.py'",
            Some("tail"),
            5,
        ),
        (
            "python -m pytest -q pkg/?.txt",
            "python -m pytest -q pkg/c.txt",
            None,
            0,
        ),
        (
            "python -m pytest -q 'tests/test_termui.py' tests/*.py 2>&1 | head -20",
            "python -m pytest -q tests/test_termui.py tests/test_termui.py",
            Some("head"),
            20,
        ),
    ] {
        let (peeled_core, directory, peeled_kind, peeled_count) =
            peeled(command, &root).unwrap_or_else(|| panic!("no peel for {command}"));
        assert_eq!(peeled_core, core, "{command}");
        assert_eq!(directory, root, "{command}");
        assert_eq!(peeled_kind.as_deref(), kind, "{command}");
        assert_eq!(peeled_count, count, "{command}");
    }
}

/// A glob whose expansion the peel cannot know exactly keeps the refusal: a
/// quoted part inside the pattern, another expansion beside it, a directory
/// change before it, a pattern in command or redirect position, a bracket
/// form it does not model, a path outside the directory it reads, and a
/// pattern in an output filter.
#[test]
fn a_glob_the_peel_cannot_read_exactly_keeps_the_refusal() {
    let root = fixture("globs-refused");
    std::fs::create_dir_all(root.join("pkg")).unwrap();
    std::fs::create_dir_all(root.join("uni")).unwrap();
    for name in [
        "pkg/a.py",
        "pkg/ab.py",
        "pkg/B.py",
        "uni/a.py",
        "uni/ab.py",
        "uni/\u{e9}.md",
    ] {
        std::fs::write(root.join(name), "").unwrap();
    }
    for command in [
        "python -m pytest pkg/'a'*.py | tail -3",
        "CI=1 SELECTED=*.py python -m pytest pkg/a.py | tail -3",
        "CI=1 pk*/a.py -q | tail -3",
        // Two matches: the shell's locale decides their order.
        "python -m pytest pkg/a*.py | tail -3",
        "python -m pytest pkg/?.py | tail -3",
        "python -m pytest pkg/*.py | tail -3",
        // Outside ASCII the locale decides what `?` matches, even for an
        // ASCII pattern that matches nothing or one ASCII name here.
        "python -m pytest uni/?.md | tail -3",
        "python -m pytest uni/??.md | tail -3",
        "python -m pytest uni/a?.py | tail -3",
        "python -m pytest uni/\u{e9}*.md | tail -3",
        // Bash expands the `~` after `=`, which the core would pass as is.
        "PYTHONPYCACHEPREFIX=~/cache python -m pytest pkg/B*.py | tail -3",
        "python -m pytest PREFIX=~ pkg/B*.py | tail -3",
        "python -m pytest PATHS=a:~ pkg/B*.py | tail -3",
        "python -m pytest pkg/\\a*.py | tail -3",
        "python -m pytest $ARGS pkg/*.py | tail -3",
        "cd pkg && python -m pytest *.py | tail -3",
        "pk*/a.py -q | tail -3",
        "python -m pytest pkg/[[:alpha:]].py | tail -3",
        "python -m pytest pkg/[a-c].py | tail -3",
        "python -m pytest /etc/*.conf | tail -3",
        "python -m pytest ../*/a.py | tail -3",
        "python -m pytest pkg/*.py > out* 2>&1",
        // A filter after the core's `|` is read as written.
        "python -m pytest pkg/a.py 2>&1 | grep pk*",
    ] {
        assert!(
            peel(command, root.to_str().unwrap(), None, None, false).is_err(),
            "{command}"
        );
    }
    // Read from another directory, the match names a file the core, which
    // runs in the workspace, would not find there.
    let elsewhere = root.join("pkg");
    let command = "python -m pytest B*.py | tail -3";
    assert!(
        peel(
            command,
            root.to_str().unwrap(),
            elsewhere.to_str(),
            None,
            false
        )
        .is_err(),
        "{command}"
    );
    assert!(
        peel(command, elsewhere.to_str().unwrap(), None, None, false)
            .is_ok_and(|core| core.is_some()),
        "{command}"
    );
}

/// A Python heredoc wraps nothing, so the sink runs it as it stands. Its
/// body is source the shell never lexes: an apostrophe in a comment is not
/// an open quote, and must not turn the call into a refusal that sends it
/// to Guard's Python sink.
#[test]
fn a_python_heredoc_with_a_quote_in_a_comment_is_not_wrapped() {
    let root = fixture("heredoc-comment-quote");
    for command in [
        "python3 << 'EOF'\nfrom toolz import compose\n# it's\nprint(1)\nEOF",
        "python3 - <<'PY'\n# say \"hi\nprint(1)\nPY",
        "timeout 30 python3 - <<'PY'\nprint(1)  # don't\nPY\n",
    ] {
        assert_eq!(
            peel(command, root.to_str().unwrap(), None, None, false),
            Ok(None),
            "{command}"
        );
    }
    // A `cd` in front still wraps the call, and the peel still refuses it.
    assert!(peel(
        "cd web && python3 << 'EOF'\n# it's\nEOF",
        root.to_str().unwrap(),
        None,
        None,
        false
    )
    .is_err());
}
