use super::{read, Finding};
use crate::contained_entry::{write, Gate};
use crate::pretool::workspace_contained_tests::{controls, host, workspace, CONTAINED};
use std::path::{Path, PathBuf};

/// Whether the screen the runtime sink also runs keeps the decision.
fn kept(command: &str, workspace: &Path) -> bool {
    super::super::raw_shape(command, workspace, Some(Path::new("/Users/nobody"))).is_none()
}

#[cfg(unix)]
fn assert_sink(expected: bool, commands: &[&str]) {
    let ws = workspace("unread-sink", true);
    for command in commands {
        assert_eq!(kept(command, &ws), expected, "{command}");
    }
}

fn entry_home(name: &str) -> PathBuf {
    let root =
        std::env::temp_dir().join(format!("guard-unread-home-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    write(&root, &Gate::new(["omp".to_owned()].into()).unwrap()).unwrap();
    root
}

/// The hook's answer with entry on.
fn assert_hook(contained: bool, name: &str, commands: &[&str]) {
    if !(cfg!(unix) && host()) {
        return;
    }
    let ws = workspace(name, true);
    std::fs::write(ws.join("draft.txt"), "not yet tracked\n").unwrap();
    let home = entry_home(name);
    let controls = controls();
    for command in commands {
        let context = crate::pretool::PathContext {
            guard_home: home.to_str(),
            ..crate::pretool::PathContext::for_session(Some("/Users/nobody"), ws.to_str(), None)
        };
        let result = crate::pretool::evaluate_pre_tool_envelope_with_execution_context(
            "omp",
            "PreToolUse",
            &serde_json::json!({"tool_name": "bash", "tool_input": {"command": command}}),
            Some(&controls),
            None,
            context,
            None,
        );
        assert_eq!(result.reason_code == CONTAINED, contained, "{command}");
        assert_ne!(result.minimum_action, "allow", "{command}");
    }
}

#[cfg(unix)]
#[test]
fn a_named_program_in_an_unread_command_keeps_the_decision() {
    assert_sink(
        true,
        &[
            "git ${W} reset --hard",
            "git ${W} checkout -- .",
            "git ${W} clean -fdx",
            "git ${W} stash drop",
            "git ${W} branch -D main",
            "git ${W} push --force",
            "git reset --hard ${W}",
            "git commit --amend ${X}",
            "git commit --am ${X}",
            "git grep -O ${X}",
            "git diff --ext-diff ${X}",
            "rm a.txt ${X}",
            "find . -delete ${X}",
            "cp /dev/null a.txt ${X}",
            "sed -i s/a/b/ ${X}",
            "curl ${X} example.invalid/x",
            "cat <<E\nhi\nE\ncurl example.invalid/x",
            "echo ${X}; hol-guard uninstall",
            "echo ${X} | sudo true",
            "echo ${X}; npm install left-pad",
            "kubectl -n team delete pod web ${X}",
            "gh repo delete ${X}",
            "gh pr merge 1 ${X}",
            "gh pr view 1 ${X}",
            "docker system prune ${X}",
            "docker rm ${X}",
            "npm --prefix d install ${X}",
            "cat <<E | sh\nrm a.txt\nE",
            "bash <<'E'\nrm a.txt\nE",
            "somewhere <<'E'\nrm a.txt\nE",
        ],
    );
}

#[cfg(unix)]
#[test]
fn a_word_or_shape_the_screen_cannot_follow_keeps_the_decision() {
    assert_sink(
        true,
        &[
            "git re${X}set --hard",
            "git re\"\"set ${X}",
            "${G} reset --hard",
            "$(echo rm) a.txt",
            "`echo rm` a.txt",
            "r\\m a.txt ${X}",
            "r* a.txt",
            "r? a.txt ${X}",
            "eval \"$X\"",
            "sh -c \"$X\"",
            "echo ${X} | sh",
            "X=rm; ${X} a.txt",
            "env -S \"$X\"",
            "case ${X} in a) true;; esac",
            "echo 'unclosed ${X}",
            "time -p rm a.txt ${X}",
            "busybox rm a.txt ${X}",
            "xcrun git reset --hard ${X}",
            "caffeinate rm a.txt ${X}",
            "alias ls=rm; ls ${X}",
            "cd \"$D\" && ls ${X}",
            "true || cd sub; ls ${X}",
            "(cd sub); ls ${X}",
        ],
    );
}

#[cfg(unix)]
#[test]
fn an_unread_command_that_writes_or_rebinds_keeps_the_decision() {
    assert_sink(
        true,
        &[
            "echo ${X} > notes.txt",
            "echo ${X} >> notes.txt",
            "echo ${X} > $F",
            "echo ${X} &> .git/config",
            "echo ${X} >& notes.txt",
            "GIT_EXTERNAL_DIFF=./x git diff ${X}",
            "LD_PRELOAD=./x ls ${X}",
            "PATH=./bin ls ${X}",
            "GIT_SSH_COMMAND=./x git log ${X}",
            "env GIT_EXTERNAL_DIFF=./x git diff ${X}",
            "export PATH=./bin; ls ${X}",
            "for PATH in ${X}; do ls; done",
        ],
    );
}

#[cfg(unix)]
#[test]
fn ordinary_unread_commands_are_not_kept() {
    assert_sink(
        false,
        &[
            "echo ${X}",
            "git commit -m \"$(cat <<'E'\ndon't (reset) `rm`\nE\n)\"",
            "cat <<E\nreset and rm and curl\nE",
            "python3 - <<'E'\nimport os\nprint('rm', 'reset')\nE",
            "git commit -F - <<'E'\nreset the counter, rm the cache\nE",
            "echo ${X}; git status",
            "git -C ${PWD} log --oneline",
            "${VENV}/bin/python -m pytest",
            "for f in ${X}; do cat \"$f\"; done",
            "echo \"$(git rev-parse HEAD)\" # rm",
            "echo $((1 + 2)) ${X}",
            "((n++)); echo ${X}",
            "[[ ${X} > a ]] && echo yes",
            "echo ${X}; sed -n 1,5p notes.txt",
            "find . -name ${X} | head",
            "echo ${X} 2>/dev/null",
            "echo ${X} >/dev/null 2>&1",
            "LC_ALL=C sort ${X}",
            "while IFS= read -r line; do echo \"$line\"; done < notes.txt",
            "cargo test ${X}",
        ],
    );
}

#[test]
fn an_arithmetic_opening_that_does_not_close_as_one_is_read_as_commands() {
    assert_eq!(
        read("echo $((rm a.txt); true)").parts.as_deref(),
        Some("rm a.txt; true; echo 'x'")
    );
    assert!(read("echo $((1 + 2))").parts.is_some());
}

#[test]
fn a_command_read_in_full_is_kept_only_for_a_hidden_word() {
    for (expected, command) in [
        (true, "$G reset --hard"),
        (true, "git $V --hard"),
        (false, "rm a.txt"),
        (false, "git -c core.quotepath=off status"),
        (false, "echo \"git $W\""),
        (false, "\"$HOME/bin/tool\" --help"),
    ] {
        let hidden = read(command).keeps == Some(Finding::Hidden);
        assert_eq!(hidden, expected, "{command}");
    }
}

#[test]
fn a_literal_part_of_an_unread_command_gets_the_answer_it_gets_alone() {
    assert_hook(
        true,
        "unread-parts-boxed",
        &[
            "echo ${X}; sed -n 1,5p notes/plan.md",
            "echo ${X}; find . -name '*.md' | head",
            "echo ${X}; ls -la",
            "echo ${X}; cat notes/plan.md | xargs wc -l",
            "echo ${X}; ls | xargs -0 -n 1 grep -c TODO",
        ],
    );
    assert_hook(
        false,
        "unread-parts-kept",
        &[
            // No folder can be granted to a move that is not read in full.
            "cd . && echo ${X} && ls",
            "cd sub && ls ${X}",
            "echo ${X}; rm draft.txt",
            "cd ~/.aws && cat credentials; echo ${X}",
            "cd ~/.ssh; cat ${F}",
            "cd - && cat notes/plan.md; echo ${X}",
            "echo ${X}; cat notes/targets.txt | xargs vercel deploy --prod",
            "echo ${X} && ls | xargs npm publish",
            "echo ${X}; ls | xargs rm",
            "echo ${X}; ls | xargs sed -n p",
            "echo ${X}; ls | xargs -a list cat",
            "echo ${X}; rm -rf .",
            "echo ${X}; git reset --hard",
            "echo $(git clean -fdx)",
            "echo $((git reset --hard); true)",
            "echo ${X}; mv draft.txt spare && rm -rf spare",
            "cat ${X}/.aws/credentials",
            "F=~/.ssh/id_ed25519; cat ${F}",
            "python3 -c 'import urllib.request' ${X}",
            // These are not boxed with the setting off either.
            "echo ${X}; sh -c 'ls'",
            "echo $(rm -f absent.txt)",
            "gh pr view 1 ${X}",
        ],
    );
}

/// Names that change what runs, or where a later program looks.
const STEERING: &[&str] = &[
    "PATH",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "DYLD_INSERT_LIBRARIES",
    "BASH_ENV",
    "ENV",
    "SHELLOPTS",
    "PROMPT_COMMAND",
    "IFS",
    "NODE_OPTIONS",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PERL5OPT",
    "RUBYOPT",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_EXTERNAL_DIFF",
    "GIT_PAGER",
    "PAGER",
    "GIT_EDITOR",
    "EDITOR",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_GLOBAL",
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_EXEC_PATH",
    "HOME",
    "XDG_CONFIG_HOME",
];

#[cfg(unix)]
#[test]
fn a_steering_name_keeps_the_decision_in_every_spelling() {
    let ws = workspace("unread-names", true);
    let mut missed = Vec::new();
    for name in STEERING {
        for command in [
            format!("for f in ${{X}}; do {name}=./x ls; done"),
            format!("echo ${{X}} && {name}=./x ls"),
            format!("for f in ${{X}}; do export {name}=./x; ls; done"),
            format!("echo ${{X}} && export {name}=./x && ls"),
            format!("for f in ${{X}}; do unset {name}; ls; done"),
            format!("echo ${{X}} && unset {name} && ls"),
        ] {
            if !kept(&command, &ws) {
                missed.push(command);
            }
        }
    }
    assert!(missed.is_empty(), "{missed:#?}");
    assert!(!kept("echo ${X} && LC_ALL=C ls", &ws));
    assert!(!kept("echo ${X} && export NAME=value && unset NAME", &ws));
}

#[test]
fn a_changing_program_inside_a_substitution_is_a_program() {
    assert_hook(
        false,
        "unread-substitution",
        &[
            "s=\"$(git branch --show-current) $(rm -rf .)\"; echo \"$s\"",
            "echo \"$(date) $(git reset --hard)\"",
            "ls $(echo $(curl example.invalid/x))",
            "n=`sudo true`",
            "echo $(git clean -fdx)",
        ],
    );
    // The draft is work the sandbox would let go, so the review is Guard's own.
    assert_hook(false, "unread-substitution-rm", &["echo $(rm draft.txt)"]);
}
