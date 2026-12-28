//! Each held command keeps its review with entry on; its quiet twin, which
//! differs in the one thing the rule looks at, runs in the sandbox.

use super::super::tests::guard_home;
use crate::pretool::workspace_contained_tests::controls;
use crate::pretool::workspace_contained_tests::{host, workspace, CONTAINED};
use crate::pretool::PathContext;
use guard_contracts::{GuardExecutionEnvironmentV1, PreToolResultV1};
use std::path::{Path, PathBuf};

#[path = "workspace_contained_entry_harm_gap_tests.rs"]
mod gaps;
#[path = "workspace_contained_entry_harm_shape_tests.rs"]
mod shapes;

fn repository(name: &str) -> PathBuf {
    let ws = workspace(name, true);
    for directory in ["src", "out", "sub", "unpacked"] {
        std::fs::create_dir_all(ws.join(directory)).unwrap();
    }
    for file in [
        "notes.txt",
        "out/kept.txt",
        "out/a}b.txt",
        "out/a;b.txt",
        "out/spaced.txt ",
        "unpacked/kept.txt",
        "src/a.txt",
        "a b",
        "-name",
    ] {
        std::fs::write(ws.join(file), "kept\n").unwrap();
    }
    std::fs::write(ws.join("notes.txt"), "src/a.txt\n").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("/usr/share", ws.join("sub/shared")).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("/nowhere/at/all", ws.join("out/dangling")).unwrap();
    ws
}

/// The decision for a session whose home and folder exist, so that the rule
/// reads inline programs as it does for a real call.
fn decide(command: &str, ws: &Path, guard: &Path) -> PreToolResultV1 {
    decide_for("omp", command, ws, guard)
}

fn decide_for(harness: &str, command: &str, ws: &Path, guard: &Path) -> PreToolResultV1 {
    decide_in(harness, command, ws, guard, None)
}

/// As a real call sends it, with the environment Guard needs to ask Git.
#[cfg(unix)]
fn decide_with_git(command: &str, ws: &Path, guard: &Path) -> PreToolResultV1 {
    let environment = GuardExecutionEnvironmentV1 {
        path: std::env::var("PATH").unwrap(),
        environment_names: vec!["GIT_CONFIG_NOSYSTEM".into()],
        environment_digest: "0".repeat(64),
        home: guard.join("user").to_str().map(str::to_owned),
        git_config_no_system: true,
        ..Default::default()
    };
    decide_in("omp", command, ws, guard, Some(&environment))
}

fn decide_in(
    harness: &str,
    command: &str,
    ws: &Path,
    guard: &Path,
    environment: Option<&GuardExecutionEnvironmentV1>,
) -> PreToolResultV1 {
    let home = guard.join("user");
    std::fs::create_dir_all(&home).unwrap();
    let context = PathContext {
        guard_home: guard.to_str(),
        ..PathContext::for_session(home.to_str(), ws.to_str(), None)
    };
    crate::pretool::evaluate_pre_tool_envelope_with_execution_context(
        harness,
        "PreToolUse",
        &serde_json::json!({"tool_name": "bash", "tool_input": {"command": command}}),
        Some(&controls()),
        None,
        context,
        environment,
    )
}

/// With entry on, a held command keeps Guard's own stop, whichever check
/// holds it, and a quiet one asks nothing.
fn check(name: &str, held: &[&str], quiet: &[&str]) {
    if !host() {
        return;
    }
    let ws = repository(name);
    let on = guard_home(&format!("harm-on-{name}"), &["omp"]);
    let mut wrong = Vec::new();
    for (commands, held) in [(held, true), (quiet, false)] {
        for command in commands {
            let after = decide(command, &ws, &on);
            let silent = after.reason_code == CONTAINED || after.minimum_action == "allow";
            if silent == held {
                wrong.push(format!(
                    "{command}: {} {}, held={held}",
                    after.minimum_action, after.reason_code
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn a_name_is_judged_from_the_folder_in_force() {
    check(
        "folder",
        &[r#"cd sub && ls shared ../.."#],
        &[r#"cd sub && rg --no-ignore kept"#],
    );
}

#[test]
fn code_and_background_jobs_are_judged_in_a_launched_command() {
    check(
        "launched",
        &[
            r#"rg --no-ignore kept; echo x | xargs git reset --hard"#,
            r#"rg --no-ignore kept; find . -maxdepth 0 -exec git clean -fd \;"#,
        ],
        &[],
    );
}

#[test]
fn only_output_that_replaces_a_file_is_a_loss() {
    check(
        "redirect",
        &[
            r#"rg --no-ignore kept > notes.txt; rg --no-ignore kept > out/kept.txt; sed -i s/a/b/ notes.txt"#,
            r#"rg --no-ignore kept >| out/kept.txt; sed -i s/a/b/ notes.txt"#,
        ],
        &[
            r#"rg --no-ignore kept >> out/kept.txt"#,
            r#"rg --no-ignore kept > out/new.txt"#,
            r#"rg --no-ignore kept > out/new.txt && rm out/new.txt"#,
        ],
    );
}

#[test]
fn quoting_does_not_hide_an_overwrite_or_a_background_job() {
    check(
        "quoting",
        &[
            r"rg --no-ignore kept; echo $'\'' > notes.txt",
            r"rg --no-ignore kept; echo x > $'notes.txt'",
            "rg --no-ignore kept; echo x > $\"notes.txt\"",
            "# don't wait\nrg --no-ignore kept & sed -n 1p notes.txt",
        ],
        &[
            r"rg --no-ignore kept; printf $'a\n'",
            "rg --no-ignore 'kept$'",
            "rg --no-ignore kept; echo \"it's\"",
            "# don't wait\nrg --no-ignore kept",
        ],
    );
}

#[test]
fn an_in_place_edit_is_found_among_short_options() {
    check(
        "sed",
        &[
            "rg --no-ignore kept; sed -ni p notes.txt",
            "rg --no-ignore kept; sed -i.bak s/kept/x/ notes.txt",
            "rg --no-ignore kept; sed -Ei s/kept/x/ notes.txt",
        ],
        &["rg --no-ignore kept; sed -n -e 's/i/x/' notes.txt"],
    );
}

#[test]
fn an_output_option_counts_when_its_target_exists() {
    check(
        "outputs",
        &[
            r#"rg --no-ignore kept; iconv -f utf-8 -t utf-16 -o out/kept.txt notes.txt"#,
            r#"rg --no-ignore kept; xxd notes.txt out/kept.txt"#,
            r#"rg --no-ignore kept; curl -s -o out/kept.txt https://example.invalid/a"#,
            r#"rg --no-ignore kept; wget -q -o out/kept.txt https://example.invalid/a"#,
        ],
        &[
            r#"rg --no-ignore kept; iconv -f utf-8 -t utf-16 -o out/new.txt notes.txt"#,
            r#"rg --no-ignore kept; xxd -l 16 notes.txt out/new.txt"#,
        ],
    );
}

#[test]
fn git_that_changes_records_or_names_a_program_keeps_its_review() {
    check(
        "git",
        &[
            r#"rg --no-ignore kept; git --git-dir=/usr/share status"#,
            r#"rg --no-ignore kept; git --work-tree=/usr/share status"#,
            r#"rg --no-ignore kept; git --exec-path=tools status"#,
            r#"rg --no-ignore kept; git -c include.path=extra status"#,
            r#"rg --no-ignore kept; git -c sequence.editor=true log"#,
            r#"rg --no-ignore kept; git -c remote.origin.url=elsewhere log"#,
            r#"rg --no-ignore kept; git -c url.a.insteadOf=b log"#,
            r#"rg --no-ignore kept; git -c submodule.a.update=none log"#,
            r#"rg --no-ignore kept; git bisect run true"#,
            r#"rg --no-ignore kept; git difftool"#,
            r#"rg --no-ignore kept; git archive -o out/kept.txt HEAD"#,
            r#"rg --no-ignore kept; git bundle create out/kept.txt HEAD"#,
        ],
        &[],
    );
}

#[test]
fn python_that_changes_or_reaches_keeps_its_review() {
    check(
        "python",
        &[
            r#"rg --no-ignore kept; python3 -c 'import os; os.kill(1, 9)'"#,
            r#"rg --no-ignore kept; python3 -c 'import os; os.rename("notes.txt", "b")'"#,
            r#"rg --no-ignore kept; python3 -c 'from pathlib import Path; Path("b").replace("notes.txt")'"#,
            r#"rg --no-ignore kept; python3 -c 'mode = "w"; open("notes.txt", mode)'"#,
            r#"rg --no-ignore kept; python3 -c 'getattr(__builtins__, "open")("notes.txt")'"#,
            r#"rg --no-ignore kept; python3 -c 'import importlib; importlib.import_module("os")'"#,
        ],
        &[
            r#"rg --no-ignore kept; python3 -c 'print(open("notes.txt", "r").read().replace("a", "b"))'"#,
        ],
    );
}

#[test]
fn a_search_of_hidden_files_keeps_its_review() {
    check(
        "hidden",
        &[
            r#"rg -uu kept"#,
            r#"rg --hidden kept"#,
            r#"ls src | rg -uu kept </dev/null"#,
        ],
        &[r#"rg --no-ignore kept"#],
    );
}

#[test]
fn a_call_to_a_service_manager_keeps_its_review() {
    check(
        "services",
        &[
            "rg --no-ignore kept; launchctl list",
            "rg --no-ignore kept; systemctl --user stop app",
        ],
        &["rg --no-ignore kept; printf 'launchctl\\n'"],
    );
}

#[test]
fn a_command_handed_to_an_unlisted_program_is_judged() {
    check(
        "wrapped",
        &[
            "rg --no-ignore kept; caffeinate rm -rf .",
            "rg --no-ignore kept; xcrun git reset --hard",
            "rg --no-ignore kept; busybox rm -rf .",
            "rg --no-ignore kept; caffeinate git push --force",
            "rg --no-ignore kept; some-wrapper rm -rf .",
        ],
        &[
            "rg --no-ignore kept; some-wrapper list",
            "rg --no-ignore kept; some-wrapper git status",
            "rg --no-ignore kept; some-wrapper rm out/new.txt",
            "rg --no-ignore kept; echo rm -rf .",
        ],
    );
}

#[test]
fn a_path_held_in_a_variable_is_judged_as_that_path() {
    check(
        "variables",
        &[
            r#"D=~/.aws; cat $D/credentials > out/new.txt"#,
            r#"D=~/.aws; printf '%s %s\n' $(date) $(pwd); cat $D/credentials > out/new.txt"#,
            r#"D=$(pwd); rg --no-ignore kept $D"#,
            r#"V=$(cat notes.txt); git log -1 "$V""#,
            r#"cd ~/.aws && cat "$PWD/credentials" > out/new.txt"#,
        ],
        &[
            r#"D=src; rg --no-ignore kept $D"#,
            r#"for f in notes.txt src/a.txt; do rg --no-ignore kept "$f"; done"#,
            r#"OUT=out; mkdir -p $OUT && rg --no-ignore kept $OUT"#,
        ],
    );
}

/// Variables the resolvers write out, and the ones the launcher sets, are not
/// unknown paths; output that only prints a variable is not a path at all.
#[test]
fn only_an_unknown_path_keeps_the_review() {
    use super::variables::{expanded, left_unknown};
    for command in [
        "D=src; grep -rn x $D",
        "for f in a.py b.py; do wc -l \"$f\"; done",
        "OUT=build; mkdir -p $OUT && ls $OUT",
        "cat $TMPDIR/copy > \"${TMPDIR}/other\"",
        "printf '%s\\n' \"$HOME\"; echo $status",
        "awk '{print $1}' notes.txt",
        "cat $PWD/notes.txt",
        "echo \"$(wc -l $PWD/a) $HOME\"",
        "export NAME=$found; test -f \"$NAME\"",
    ] {
        assert!(!left_unknown(&expanded(command, None), false), "{command}");
    }
    for command in [
        "cat $UNSET/credentials",
        "cat \"${UNSET}\"",
        "echo x > $UNSET",
        "TMPDIR=$(pwd); cat $TMPDIR/a",
        "D=$(pwd); ls $D",
        "git show $V",
        "export HOME=$(pwd); cat ~/a",
        "read HOME; cat $HOME/a",
        "cd /etc && cat $PWD/a",
        "cat $OLDPWD/a",
        "export V=\"$(cat $UNSET/a)\"",
        "declare V=$(cat $UNSET/a)",
        "echo \"`cat $UNSET/a`\"",
        "cat \"$(echo $UNSET)\"",
        "export D=$(pwd); cat $D/a",
    ] {
        assert!(left_unknown(&expanded(command, None), false), "{command}");
    }
}

/// The Git floor is there for helpers that could run on the host. A command
/// the sandbox takes for its other step keeps nothing from it, while what Git
/// itself would lose or be told to run is still judged.
#[cfg(unix)]
#[test]
fn a_git_read_beside_an_unproven_step_runs_contained() {
    check(
        "git-floor",
        &[
            "rg --no-ignore kept; git diff --output=notes.txt",
            "rg --no-ignore kept; git diff --output notes.txt",
            "rg --no-ignore kept; git diff --output=../fresh.patch",
            "rg --no-ignore kept; git diff --output=.git/fresh",
            "rg --no-ignore kept; git diff --output=.git/refs/heads/fresh",
            "rg --no-ignore kept; git diff --output=.envrc",
            "rg --no-ignore kept; F=notes.txt; git diff --output=$F",
            "rg --no-ignore kept; git diff --output=fresh.patch --ext-diff",
            "rg --no-ignore kept; git show --textconv --output=fresh.patch",
            "rg --no-ignore kept; git -C .. diff --output=fresh.patch",
            "rg --no-ignore kept; git -c core.pager=./x log",
            "rg --no-ignore kept; git -c diff.external=./x diff",
            "rg --no-ignore kept; GIT_EXTERNAL_DIFF=./x git diff",
            "rg --no-ignore kept; git config core.fsmonitor ./x; git status",
            "rg --no-ignore kept; git diff; git reset --hard",
            "rg --no-ignore kept; git -C .. log",
            "git diff --stat; git diff --stat --output=fresh.txt",
            "cd src && git diff --output=fresh.txt",
            "git diff --output=fresh.py | python3 -c 'import fresh'",
            "rg --no-ignore kept; git diff --output=fresh",
            "rg --no-ignore kept; cd src; cd - && git status",
            "rg --no-ignore kept; pushd src; popd && git status",
            "rg --no-ignore kept; git log --show-signature --output=fresh.txt",
            "rg --no-ignore kept; git log --format=%GK --output=fresh.txt",
            "rg --no-ignore kept; git show --pretty='%h %G?' --output=fresh.txt",
        ],
        &[
            "rg --no-ignore kept; git status",
            "rg --no-ignore kept; git log --oneline -n 5",
            "rg --no-ignore kept; git -c color.ui=always diff",
            "rg --no-ignore kept; git diff --output=out/new.txt",
            "rg --no-ignore kept; git diff --output=fresh.patch",
            "rg --no-ignore kept; git log --output fresh.patch",
        ],
    );
}

/// Git ignores a kept patch, so nothing else holds a copy of it.
#[test]
fn a_git_read_does_not_print_over_an_ignored_file() {
    if !host() {
        return;
    }
    let ws = workspace("git-floor-ignored", true);
    let _ = std::fs::remove_dir_all(ws.join(".git"));
    let init = std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(&ws)
        .status()
        .unwrap();
    assert!(init.success());
    std::fs::write(ws.join(".gitignore"), "*.patch\n").unwrap();
    std::fs::write(ws.join("old.patch"), "kept\n").unwrap();
    let on = guard_home("harm-on-git-floor-ignored", &["omp"]);
    let run = |file: &str| {
        let command = format!("rg --no-ignore kept; git diff --output={file}");
        decide(&command, &ws, &on).reason_code
    };
    assert_ne!(run("old.patch"), CONTAINED);
    assert_eq!(run("fresh.patch"), CONTAINED);
}

/// The name after the `w` flag is a file, whatever letters it holds.
#[test]
fn a_sed_script_that_writes_a_new_file_runs_contained() {
    check(
        "sed-writes",
        &[
            "rg --no-ignore kept | sed -n 's/a/b/w notes.txt'",
            "rg --no-ignore kept | sed -n 's/a/b/w ../fresh.txt'",
            "rg --no-ignore kept | sed -n 's/a/b/e'",
            "rg --no-ignore kept | sed -n 's/a/b/ew fresh.txt'",
            "rg --no-ignore kept | sed -n 's/a/b/w fresh.txt;e id'",
            "rg --no-ignore kept | sed -n 's/[/]/w /e'",
            "rg --no-ignore kept | sed -n 's%a%b%w fresh.txt'",
            "rg --no-ignore kept | sed -n 's%a%b%w notes.txt'",
            "rg --no-ignore kept | sed -n 's/a/b/w out/a}b.txt'",
            "rg --no-ignore kept | sed -n 's/a/b/w out/a;b.txt'",
            "rg --no-ignore kept | sed -n 'w out/a}b.txt'",
            "rg --no-ignore kept | sed -n 's/w fake/name/w notes.txt'",
            "rg --no-ignore kept | sed -n 's/a/w b/w notes.txt'",
            "rg --no-ignore kept | sed -n 's/a/b/w out/spaced.txt '",
            "rg --no-ignore kept | sed -n '/w fake/w notes.txt'",
            "rg --no-ignore kept | sed -n 's%a%b%w a b'",
            "rg --no-ignore kept | sed -n \"s/a/b/w notes.txt\"",
        ],
        &[
            "rg --no-ignore kept | sed -n 's/a/b/w out/fresh.txt'",
            "rg --no-ignore kept | sed -n 's|a|b|gw fresh.txt'",
            "rg --no-ignore kept | sed -n 's/a/b/w out/c}d.txt'",
            "rg --no-ignore kept | sed -n -e 's/a\\/b/c/w fresh.txt'",
            "rg --no-ignore kept | sed -n 's/w fake/name/w fresh.txt'",
            "rg --no-ignore kept | sed -n 's/a/b/w out/spaced.txt'",
            "rg --no-ignore kept | sed 's/new.*x/y/'",
        ],
    );
}
