//! Text given to the shell to run later is judged like the command it is.
use super::{later_text_written_out, may_defer};
#[cfg(unix)]
use crate::pretool::workspace_contained_tests::{host, reason, workspace, CONTAINED};

/// A check of a project file, which the workspace sandbox runs.
#[cfg(unix)]
const CHECK: &str = "python3 -m json.tool data.json >/dev/null";

#[cfg(unix)]
struct Project(std::path::PathBuf);

#[cfg(unix)]
impl Project {
    fn new(name: &str) -> Self {
        let root = workspace(name, true);
        std::fs::write(root.join("data.json"), "{}\n").unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/a.txt"), "a\n").unwrap();
        Self(root)
    }

    fn reason(&self, command: &str) -> String {
        reason("claude-code", command, &self.0, true)
    }

    /// The command stops, alone and beside one the sandbox runs.
    fn assert_stops(&self, command: &str) {
        let checked = command.replace("; ls", &format!("; {CHECK}"));
        for command in [command.to_owned(), format!("{command}\n{CHECK}"), checked] {
            let reason = self.reason(&command);
            assert!(
                reason != CONTAINED && reason != self.reason("ls"),
                "{command}: {reason}"
            );
        }
    }
}

#[cfg(unix)]
impl Drop for Project {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(unix)]
#[test]
fn an_action_that_would_stop_alone_stops_in_a_trap() {
    let project = Project::new("deferred-action");
    assert_eq!(project.reason(CHECK) == CONTAINED, host());
    for action in [
        "rm -rf src",
        "cat .git/config",
        "git push --force origin main",
    ] {
        for command in [
            format!("trap '{action}' EXIT; ls"),
            format!("trap \"{action}\" EXIT; ls"),
            format!("trap -- '{action}' EXIT INT TERM; ls"),
            format!("trap '{action}' 0\nls"),
            format!("ls; trap '{action}' EXIT"),
            format!("trap 'echo bye; {action}' EXIT; ls"),
            format!("trap 'echo bye' INT; trap '{action}' EXIT; ls"),
            format!("trap 'trap \"{action}\" EXIT' USR1; ls"),
            // A shell runs these too: `-x` fails, and the rest follows it.
            format!("trap -- '-x; {action}' EXIT; ls"),
            format!("trap '-x; {action}' EXIT; ls"),
            format!("trap -- '-; {action}' EXIT; ls"),
            format!("trap 'é; {action}' EXIT; ls"),
        ] {
            project.assert_stops(&command);
        }
    }
}

#[cfg(unix)]
#[test]
fn a_trap_is_found_however_it_is_written() {
    let project = Project::new("deferred-spelling");
    for set in [
        "(trap 'cat .git/config' EXIT; ls)",
        "{ trap 'cat .git/config' EXIT; ls; }",
        "for i in 1; do trap 'cat .git/config' EXIT; done; ls",
        "if true; then trap 'cat .git/config' EXIT; fi; ls",
        "true && trap 'cat .git/config' EXIT; ls",
        "true | trap 'cat .git/config' EXIT; ls",
        "command trap 'cat .git/config' EXIT; ls",
        "command -p trap 'cat .git/config' EXIT; ls",
        "builtin trap 'cat .git/config' EXIT; ls",
        "time trap 'cat .git/config' EXIT; ls",
        "time -p trap 'cat .git/config' EXIT; ls",
        "noglob trap 'cat .git/config' EXIT; ls",
        "\\trap 'cat .git/config' EXIT; ls",
        "'trap' 'cat .git/config' EXIT; ls",
        "$'trap' 'cat .git/config' EXIT; ls",
        "tr\\ap 'cat .git/config' EXIT; ls",
        "tr\"a\"p 'cat .git/config' EXIT; ls",
        "tr\\\nap 'cat .git/config' EXIT; ls",
        "X=1 trap 'cat .git/config' EXIT; ls",
        "X+=1 trap 'cat .git/config' EXIT; ls",
        "X=$(true)y trap 'cat .git/config' EXIT; ls",
        "X=`true`y trap 'cat .git/config' EXIT; ls",
        "$EMPTY trap 'cat .git/config' EXIT; ls",
        "$(true) trap 'cat .git/config' EXIT; ls",
        "2>/dev/null trap 'cat .git/config' EXIT; ls",
        ">/dev/null trap 'cat .git/config' EXIT; ls",
        "> /dev/null trap 'cat .git/config' EXIT; ls",
        "2>&1 trap 'cat .git/config' EXIT; ls",
        "trap 2>/dev/null 'cat .git/config' EXIT; ls",
        "trap 2> /dev/null -- 'cat .git/config' EXIT; ls",
        "trap -- >/dev/null 2>/dev/null 'cat .git/config' EXIT; ls",
        "trap 2>/dev/null &>/dev/null 'cat .git/config' EXIT; ls",
        "trap 2>&1 'cat .git/config' EXIT; ls",
        "trap >&2 'cat .git/config' EXIT; ls",
        "trap 2>|/dev/null 'cat .git/config' EXIT; ls",
        "2>|/dev/null trap 'cat .git/config' EXIT; ls",
        "trap cat\\ .git/config EXIT; ls",
        "trap 'cat .git/config' EXIT; ls # note",
        "eval \"trap 'cat .git/config' EXIT\"; ls",
        "sh -c \"trap 'cat .git/config' EXIT; ls\"",
    ] {
        project.assert_stops(set);
    }
}

/// The action fires between any two commands, so its directory is unknown.
#[cfg(unix)]
#[test]
fn an_action_beside_a_change_of_directory_keeps_a_review() {
    let project = Project::new("deferred-directory");
    for command in [
        "trap 'cat config' EXIT; cd .git && ls",
        "trap 'cat config' EXIT; ls; pushd .git",
        "trap 'cd .git; cat config' EXIT; ls",
        "(cd .git; trap 'cat config' EXIT); ls",
    ] {
        project.assert_stops(command);
    }
}

/// The shell expands these before it stores the action, when it runs it, or
/// both.
#[cfg(unix)]
#[test]
fn an_action_that_still_expands_keeps_a_review() {
    let project = Project::new("deferred-expansion");
    for command in [
        "trap 'cat $F' EXIT; ls",
        "trap 'cat .g*/config' EXIT; ls",
        "trap 'cat .g?t/config' EXIT; ls",
        "trap 'cat .g[i]t/config' EXIT; ls",
        "trap 'cat .g{i,o}t/config' EXIT; ls",
        "trap 'cat .g\\it/config' EXIT; ls",
        "trap 'echo `cat .git/config`' EXIT; ls",
        "trap 'echo $(cat .git/config)' EXIT; ls",
        "trap \"$(cat hook.txt)\" EXIT; ls",
        "trap '> .git/config' EXIT; ls",
        "trap '>.git/config' EXIT; ls",
        "trap '>/dev/null cat .git/config' EXIT; ls",
        "trap 'reboot>/dev/null' EXIT; ls",
    ] {
        project.assert_stops(command);
    }
}

#[cfg(unix)]
#[test]
fn text_a_later_word_or_callback_runs_keeps_a_review() {
    let project = Project::new("deferred-callback");
    for command in [
        "alias zz='cat .git/config'\nzz",
        "alias a=1 zz='cat .git/config'\nzz",
        "alias r='rm -rf'\nr src",
        "alias ls='cat .git/config;ls'\nls",
        "builtin alias zz='cat .git/config'\nzz",
        "shopt -s expand_aliases\nalias zz='cat .git/config'\nzz",
        "alias \"$PAIR\"\nzz",
        "alias *\nzz",
        "alias z?\nzz",
        "alias -- [a-z]*\nzz",
        "mapfile * < data.json; ls",
        "mapfile -? lines < data.json; ls",
        "mapfile -t < <(ls *.py) $OPTIONS lines; ls",
        "mapfile -t < <(ls *.py) -C 'cat .git/config' lines; ls",
        "compgen -W '<(' $OPTIONS; ls",
        "mapfile -t -c 1 -C 'cat .git/config' lines < data.json; ls",
        "readarray -C 'cat .git/config' lines < data.json; ls",
        "readarray -tC 'cat .git/config' lines < data.json; ls",
        "mapfile 2>&1 -c 1 -C 'cat .git/config' lines < data.json; ls",
        "mapfile &>/dev/null -c 1 -C 'cat .git/config' lines < data.json; ls",
        "mapfile <&3 -c 1 -C 'cat .git/config' lines; ls",
        "2>|/dev/null mapfile -c 1 -C 'cat .git/config' lines < data.json; ls",
        "mapfile -d '>' -C 'cat .git/config' -c 1 lines < data.json; ls",
        "mapfile -d '>' $OPTIONS lines < data.json; ls",
        "alias 2>|/dev/null zz='cat .git/config'\nzz",
        "alias 2>&1 zz='cat .git/config'\nzz",
        "complete -C 'cat .git/config' zz; ls",
        "compgen -C 'cat .git/config'; ls",
        "compgen -F hook zz; ls",
        "bind -x '\"a\": cat .git/config'; ls",
        "enable -f ./hook.so hook; ls",
        "emulate sh -c 'cat .git/config'; ls",
        "sched +0 'cat .git/config'; ls",
    ] {
        project.assert_stops(command);
    }
}

#[cfg(unix)]
#[test]
fn an_ordinary_trap_or_lookup_decides_as_before() {
    let project = Project::new("deferred-quiet");
    let plain = project.reason(CHECK);
    for command in [
        "trap",
        "trap -p",
        "trap -l",
        "trap -p EXIT",
        "trap - EXIT",
        "trap -- - EXIT",
        "trap '' INT",
        "trap \"\" INT TERM",
        "trap 'echo done' EXIT",
        "trap 'echo stopped; exit 1' INT TERM",
        "trap 'exit 130' INT",
        "trap 2>/dev/null 'echo done' EXIT",
        "trap 2> /dev/null -- 'echo done' EXIT",
        "trap - EXIT 2>/dev/null",
        "trap 'ls' EXIT",
        "trap 'git status' EXIT",
        "alias",
        "alias ll",
        "compgen -G '*.py'; ls",
        "if compgen -G \"dist/*.whl\" > /dev/null; then ls; fi",
        "alias | grep 'l*'",
        "rg trap src",
        "rg -n 'trap|alias' src",
        "echo \"trap 'cat .git/config' EXIT\"",
        "ls trap alias",
    ] {
        let command = format!("{command}; {CHECK}");
        assert_eq!(project.reason(&command), plain, "{command}");
    }
    // An action that only prints may run in any directory.
    let moved = "(cd src && python3 -m json.tool ../data.json >/dev/null)";
    assert_eq!(
        project.reason(&format!("trap 'echo done' EXIT; {moved}")),
        project.reason(moved)
    );
}

#[test]
fn an_action_is_written_out_after_the_command() {
    let written = |command: &str| later_text_written_out(command);
    assert_eq!(
        written("trap 'cat a' EXIT; ls"),
        Some(vec!["trap 'cat a' EXIT; ls\ncat a".to_owned()])
    );
    assert_eq!(written("trap 'echo a' EXIT; cd b"), Some(Vec::new()));
    assert_eq!(written("trap '' INT; ls"), Some(Vec::new()));
    // The added line would belong to the text before it.
    for open in [
        "trap 'cat a' EXIT; ls \\",
        "trap 'cat a' EXIT; echo 'open",
        "trap 'cat a' EXIT; cat <<'END'\nbody",
    ] {
        assert_eq!(written(open), None, "{open}");
    }
    let many: String = (0..5).map(|n| format!("trap 'cat {n}' EXIT; ")).collect();
    assert_eq!(written(&many), None);
}

/// `$'\164rap'` is `trap` to the shell that reads it.
#[test]
fn a_name_spelled_in_codes_is_read() {
    for name in ["$'\\164rap'", "$'\\x74rap'", "tr$'\\141'p", "$'trap'"] {
        let command = format!("{name} 'cat a' EXIT; ls");
        assert!(may_defer(&command), "{command}");
        assert_eq!(
            later_text_written_out(&command),
            Some(vec![format!("{command}\ncat a")]),
        );
    }
    for command in ["printf '%s' $'a\\tb'; ls", "rg -n $'one\\ttwo' src"] {
        assert_eq!(
            later_text_written_out(command),
            Some(Vec::new()),
            "{command}"
        );
    }
    assert!(!may_defer("make check"));
}

/// Beside a file named `trap`, `tra[p]` is `trap`. The workspace sandbox used to
/// run a program named that way, and with it the action, unread.
#[cfg(unix)]
#[test]
fn an_action_stops_when_a_pattern_names_the_trap() {
    let project = Project::new("deferred-pattern");
    std::fs::write(project.0.join("trap"), "").unwrap();
    for name in ["tra[p]", "tr?p", "t*"] {
        project.assert_stops(&format!("{name} 'cat .git/config' EXIT; ls"));
    }
    assert_eq!(
        project.reason(&format!("[ -f data.json ] && {CHECK}")) == CONTAINED,
        host()
    );
}

/// A brace list that holds a quote is not written out before the checks, so the
/// sandbox cannot know the program and does not take it. `tr{a,}p` is written
/// out as two words: its action is `trp`, not the quoted text, so this rule has
/// nothing to add there. Another check may still ask about the odd spelling.
#[cfg(unix)]
#[test]
fn a_brace_list_that_spells_a_trap_is_read_as_the_shell_reads_it() {
    let project = Project::new("deferred-brace");
    for trap in [
        "{trap,'cat .git/config',EXIT}",
        "{trap,'cat .git/config'} EXIT",
        "{trap,'rm -rf src',EXIT}",
    ] {
        project.assert_stops(&format!("{trap}; ls"));
    }
    assert_ne!(
        project.reason("tr{a,}p 'cat .git/config' EXIT; ls"),
        super::floor::REVIEW_CODE
    );
}

/// A word after a substitution is an argument once a program is named, and a
/// word of its own unless it is attached to the closing parenthesis.
#[test]
fn an_argument_that_spells_a_builtin_is_not_one() {
    for command in [
        "d=$(pwd); grep trap a.sh b.sh",
        "d=$(pwd)\ngrep trap a.sh b.sh",
        "d=`pwd`; grep trap a.sh b.sh",
        "x=`grep trap a.sh b.sh`; ls",
        "x=$(grep trap a.sh b.sh); ls",
        "rg \"$(cat words)\"s trap src",
        "d=$(pwd); awk '{print $1, $2}' trap.log alias.log",
        "echo $(( $(ls | wc -l) * 2 )); man trap x",
    ] {
        assert_eq!(
            later_text_written_out(command),
            Some(Vec::new()),
            "{command}"
        );
    }
    for command in [
        "X=$(true)y trap 'cat a' EXIT; ls",
        "X=\"$(true)\"'y' trap 'cat a' EXIT; ls",
        "X=`true`y trap 'cat a' EXIT; ls",
        "X=$(true)y Z=1 command trap 'cat a' EXIT; ls",
        "$(true)trap 'cat a' EXIT; ls",
        "$(true) trap 'cat a' EXIT; ls",
    ] {
        assert_eq!(
            later_text_written_out(command),
            Some(vec![format!("{command}\ncat a")]),
            "{command}"
        );
    }
}

/// An action spelled like a signal is still the action once a signal follows
/// it. Alone, the word names the signal and resets the trap.
#[test]
fn an_action_named_like_a_signal_is_read() {
    for (command, action) in [
        ("trap 'TERM' EXIT; ls", "TERM"),
        ("trap 'SIGINT' 2; ls", "SIGINT"),
        ("trap '' INT TERM; trap INT TERM; ls", "INT"),
        ("bash -c 'trap '' INT TERM'", "INT"),
        ("echo '' INT TERM$''; trap INT TERM", "INT"),
        ("trap TERM WINCH; ls", "TERM"),
        ("trap TERM 2>err.log WINCH; ls", "TERM"),
        ("trap TERM $SIG; ls", "TERM"),
        ("echo \"a\"; bash -c 'trap '' INT TERM'", "INT"),
        ("echo $'\\''; trap INT TERM", "INT"),
    ] {
        let written = later_text_written_out(command);
        assert_eq!(written.as_ref().map(Vec::len), Some(1), "{command}");
        assert!(written.unwrap()[0].ends_with(action), "{command}");
    }
    for command in [
        "trap TERM; ls",
        "trap EXIT; ls",
        "trap 15; ls",
        "trap 15 EXIT; ls",
        "trap 0 1 2 15; ls",
        "trap '' INT TERM; ls",
        "trap \"\" INT TERM; ls",
        "trap -- '' INT TERM; ls",
        "trap '' INT TERM; make; trap '' INT TERM",
        "trap TERM 2>err.log; ls",
        "cd \"$dir\" && trap '' INT TERM; make",
        "echo 'a b' \"c d\"; trap \"\" INT TERM; make",
    ] {
        assert_eq!(
            later_text_written_out(command),
            Some(Vec::new()),
            "{command}"
        );
    }
}

/// A quoted `>` at the end of a command opens no redirection, so the next
/// command's words are not its own.
#[test]
fn a_quoted_operator_does_not_join_two_commands() {
    for command in [
        "compgen -W '>'; printf '%s\\n' '-F'",
        "compgen -W '>'\nprintf '%s\\n' '-F'",
    ] {
        assert_eq!(
            later_text_written_out(command),
            Some(Vec::new()),
            "{command}"
        );
    }
    for command in [
        "compgen 2>&1 -F f",
        "compgen &>a -F f",
        "compgen >|a -F f",
        "compgen 2>\\\n&1 -F f",
        "trap 'compgen 2>\\\n&1 -F f' EXIT",
    ] {
        assert_eq!(later_text_written_out(command), None, "{command}");
    }
}

/// A real, harmless command whose raw workspace lane is contained, but whose
/// deferred working directory cannot be projected. No approval may replace it.
#[cfg(unix)]
#[test]
fn a_contained_command_with_unread_deferred_text_is_a_hard_refusal() {
    use crate::pretool::workspace_contained_tests::controls;

    if !host() {
        return;
    }
    let project = Project::new("deferred-containment-floor");
    let controls = controls();
    let evaluate = |command: &str| {
        crate::pretool::evaluate_pre_tool_envelope_with_context(
            "claude-code",
            "PreToolUse",
            &serde_json::json!({"tool_name": "bash", "tool_input": {"command": command}}),
            Some(&controls),
            None,
            Some("/Users/nobody"),
            project.0.to_str(),
        )
    };
    let baseline = format!("{CHECK}; cd src");
    assert_eq!(evaluate(&baseline).minimum_action, "sandbox-required");
    let command = format!("trap 'ls' EXIT; {CHECK}; cd src");
    assert_eq!(later_text_written_out(&command), None);
    let result = evaluate(&command);
    assert_eq!(result.minimum_action, "block");
    assert_eq!(result.policy_action, "block");
    assert_eq!(result.decision, "deny");
    assert!(!result.explicitly_benign);
    assert_eq!(result.reason_code, super::floor::CONFLICT_CODE);
}
