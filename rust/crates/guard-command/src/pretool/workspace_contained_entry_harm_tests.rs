//! Each held command keeps its review with entry on; its quiet twin, which
//! differs in the one thing the rule looks at, runs in the sandbox.

use super::super::tests::guard_home;
use crate::pretool::workspace_contained_tests::controls;
use crate::pretool::workspace_contained_tests::{host, workspace, CONTAINED};
use crate::pretool::PathContext;
use guard_contracts::PreToolResultV1;
use std::path::{Path, PathBuf};

#[path = "workspace_contained_entry_harm_gap_tests.rs"]
mod gaps;

fn repository(name: &str) -> PathBuf {
    let ws = workspace(name, true);
    for directory in ["src", "out", "sub", "unpacked"] {
        std::fs::create_dir_all(ws.join(directory)).unwrap();
    }
    for file in [
        "notes.txt",
        "out/kept.txt",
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
    let home = guard.join("user");
    std::fs::create_dir_all(&home).unwrap();
    let context = PathContext {
        guard_home: guard.to_str(),
        ..PathContext::for_session(home.to_str(), ws.to_str(), None)
    };
    crate::pretool::evaluate_pre_tool_envelope_with_execution_context(
        "omp",
        "PreToolUse",
        &serde_json::json!({"tool_name": "bash", "tool_input": {"command": command}}),
        Some(&controls()),
        None,
        context,
        None,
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

#[test]
fn zz_print_temp_answers() {
    use std::os::unix::fs::PermissionsExt;
    let user = PathBuf::from(std::env::var("HOME").unwrap());
    let ws = user.join("zz-probe-work/app");
    let _ = std::fs::remove_dir_all(&ws);
    std::fs::create_dir_all(ws.join("src")).unwrap();
    std::fs::write(ws.join("README.md"), "one\ntwo\n").unwrap();
    std::fs::write(ws.join("src/a.py"), "print(1)\n").unwrap();
    let git = |arguments: &[&str]| {
        assert!(std::process::Command::new("git").arg("-C").arg(&ws).args(arguments)
            .status().unwrap().success());
    };
    git(&["init", "-q"]);
    git(&["remote", "add", "origin", "https://github.com/example-org/widgets.git"]);
    let ws = ws.canonicalize().unwrap();
    let have = Path::new("/tmp/zz-have");
    let _ = std::fs::remove_dir_all(have);
    let _ = std::fs::remove_dir_all("/tmp/zz-none");
    std::fs::create_dir_all(have).unwrap();
    std::fs::set_permissions(have, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write("/tmp/zz-have/a.py", "print(1)\n").unwrap();
    std::fs::write("/tmp/zz-a.py", "print(1)\n").unwrap();
    std::fs::write("/tmp/zz-a.sh", "echo hi\n").unwrap();
    let off = guard_home("zz-off", &[]);
    let on = guard_home("zz-on", &["omp"]);
    let ask = |command: &str, guard: &Path| {
        let context = PathContext {
            guard_home: guard.to_str(),
            ..PathContext::for_session(user.to_str(), ws.to_str(), None)
        };
        crate::pretool::evaluate_pre_tool_envelope_with_execution_context(
            "omp", "PreToolUse",
            &serde_json::json!({"tool_name": "bash", "tool_input": {"command": command}}),
            Some(&controls()), None, context, None,
        )
    };
    let mut out = format!("PROBE host={}\n", host());
    for command in [
        "mkdir -p /tmp/zz-none",
        "echo hi > /tmp/zz-new.txt",
        "echo hi > /tmp/zz-have/b.txt",
        "echo hi > /tmp/zz-none/a.txt",
        "mkdir -p /tmp/zz-none && echo hi > /tmp/zz-none/a.txt",
        "mkdir -p /tmp/zz-none; echo hi > /tmp/zz-none/a.txt",
        "mkdir -p /tmp/zz-have && echo hi > /tmp/zz-have/b.txt",
        "mkdir -p /tmp/zz-none && printf '%s\\n' hi > /tmp/zz-none/a.txt && cat /tmp/zz-none/a.txt",
        "rm -f /tmp/zz-a.py",
        "rm -rf /tmp/zz-have",
        "rm -rf /tmp/zz-none",
        "rm -rf /tmp/zz-none && mkdir -p /tmp/zz-none",
        "mkdir -p /tmp/zz-none && rm -rf /tmp/zz-none",
        "chmod +x /tmp/zz-a.sh",
        "chmod +x src/a.py",
        "bash /tmp/zz-a.sh",
        "sh /tmp/zz-a.sh",
        "/tmp/zz-a.sh",
        "python3 /tmp/zz-a.py",
        "python3 /tmp/zz-have/a.py",
        "cat > /tmp/zz-new.py <<'EOF'\nprint(1)\nEOF",
        "cat > /tmp/zz-have/n.py <<'EOF'\nprint(1)\nEOF",
        "cat > /tmp/zz-new.py <<'EOF'\nprint(1)\nEOF\npython3 /tmp/zz-new.py",
        "cat > /tmp/zz-have/n.py <<'EOF'\nprint(1)\nEOF\npython3 /tmp/zz-have/n.py",
        "mkdir -p /tmp/zz-none && cat > /tmp/zz-none/n.py <<'EOF'\nprint(1)\nEOF",
        "while read -r l; do echo \"$l\"; done < README.md",
        "while read -r l; do echo \"$l\"; echo x; done < README.md",
        "while read -r l; do printf '%s\\n' \"$l\"; done < README.md",
        "while read -r l; do wc -c \"$l\"; done < README.md",
        "while read -r l; do echo \"- $l\"; done < README.md",
        "while read -r l; do echo \"$l\" | wc -c; done < README.md",
        "while read -r l; do [ -f \"$l\" ] && echo \"$l\"; done < README.md",
        "while true; do gh run view 4751 --repo example-org/widgets; sleep 30; done",
        "while true; do gh run view 4751 --repo example-org/widgets --json status; sleep 30; done",
        "while true; do gh run view 4751; sleep 30; done",
        "while true; do date; sleep 30; done",
        "for i in 1 2 3; do gh run view 4751 --repo example-org/widgets; sleep 30; done",
        "gh run view 4751 --repo example-org/widgets",
        "gh run view 4751",
        "git fetch origin",
        "git fetch -q origin",
        "git fetch --quiet origin",
        "git fetch -q origin main",
    ] {
        let _ = std::fs::remove_file("/tmp/zz-new.txt");
        let before = ask(command, &off);
        let after = ask(command, &on);
        out.push_str(&format!(
            "PROBE {:<16} {:<44} | {:<16} {:<40} | ",
            before.minimum_action, before.reason_code, after.minimum_action, after.reason_code
        ));
        if after.minimum_action == "review" {
            out.push_str(&screens(command, &ws, &on, &user, &after));
        }
        out.push_str(&format!("{command:?}\n"));
    }
    panic!("{out}");
}

fn screens(command: &str, ws: &Path, guard: &Path, user: &Path, result: &PreToolResultV1) -> String {
    use crate::pretool::workspace_contained::entry;
    let Some(model) = super::parsed(command) else { return "unparsed ".into() };
    let compiled = controls();
    let context = PathContext {
        guard_home: guard.to_str(),
        ..PathContext::for_session(user.to_str(), ws.to_str(), None)
    };
    let payload = serde_json::json!({"tool_name": "bash", "tool_input": {"command": command}});
    let call = super::Call {
        model: Some(&model), controls: Some(&compiled), context, execution_environment: None,
        harness: "omp", event: "PreToolUse", payload: &payload,
        command_text: Some(command), deadline: None,
    };
    let mut names = vec![format!("conf={}", model.confidence)];
    let home = Some(user);
    let mut note = |name: &str, held: bool| if held { names.push(name.to_owned()) };
    note("extensions", !entry::extensions_contain(result, &compiled, &model, false));
    note("entered", crate::pretool::workspace_contained::scratch::entered(&model, command, ws, home).is_err());
    note("reach-text", entry::reach_screens::text_keeps_review(&model, command, ws, home));
    note("unread-text", entry::unread_text_keeps_review(&model, command, ws, home));
    note("text", entry::text_keeps_review(&model, Some(command), ws, home));
    note("protected", entry::protected::names_protected_object(&model, Some(command), ws, ws, user.to_str()));
    note("made-links", entry::made_links::keeps_review(&model, Some(command), ws));
    note("reach", entry::reach_screens::keeps_review(result, &call, &model, ws));
    note("unread-parts", entry::unread_parts::keeps_review(result, &call, &model, &compiled, ws));
    note("harm", super::keeps_review(&call, &model, ws));
    note("harm-code", super::runs_unsafe_code(&model, Some(command), context));
    note("harm-unknown", super::variables::left_unknown(command, true));
    note("harm-unsplit", !super::read_in_full(&model) && super::parts_of(command).is_none());
    let folders = vec![ws.to_path_buf()];
    let place = super::paths::Place { workspace: ws, folders: &folders, depth: 0, scratch: None, joined: &[] };
    note("harm-outside", super::paths::reaches_outside(&model, &place));
    note("harm-program", super::holds(&model, &place, &mut super::losses::Losses::default()));
    format!("[{}] ", names.join(","))
}
