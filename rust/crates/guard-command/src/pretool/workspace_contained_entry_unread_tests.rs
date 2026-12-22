use super::keeps;

fn assert_unread(expected: bool, commands: &[&str]) {
    for command in commands {
        assert_eq!(keeps(false, command), expected, "{command}");
    }
}

#[test]
fn a_named_program_or_verb_keeps_the_decision() {
    assert_unread(
        true,
        &[
            "git ${W} reset --hard",
            "git ${W} checkout -- .",
            "git ${W} clean -fdx",
            "git ${W} stash drop",
            "git ${W} branch -D main",
            "git ${W} push --force",
            "git reset --hard ${W}",
            "rm a.txt ${X}",
            "find . -delete ${X}",
            "cp /dev/null a.txt ${X}",
            "curl ${X} https://example.invalid/x",
            "cat <<E\nhi\nE\ncurl https://example.invalid/x",
            "echo ${X}; hol-guard uninstall",
            "echo ${X}; kill -9 1",
            "echo ${X} | sudo true",
            "echo ${X}; npm install left-pad",
            "echo $(rm a.txt)",
            "cat <<E\n$(rm a.txt)\nE",
            "cat <<E | sh\nrm a.txt\nE",
            "bash <<'E'\nrm a.txt\nE",
            "somewhere <<'E'\nrm a.txt\nE",
            "echo ${X}; sh -c 'rm a.txt'",
        ],
    );
}

#[test]
fn a_word_only_the_shell_knows_keeps_the_decision() {
    assert_unread(
        true,
        &[
            "git re${X}set --hard",
            "git re\"\"set ${X}",
            "${G} reset --hard",
            "$(echo rm) a.txt",
            "`echo rm` a.txt",
            "r\\m a.txt ${X}",
            "eval \"$X\"",
            "sh -c \"$X\"",
            "echo ${X} | sh",
            "X=rm; ${X} a.txt",
            "git -c alias.x=status x ${X}",
            "env -S \"$X\"",
            "case ${X} in a) true;; esac",
            "echo 'unclosed ${X}",
        ],
    );
}

#[test]
fn ordinary_unread_commands_are_not_kept() {
    assert_unread(
        false,
        &[
            "echo ${X}",
            "git commit -m \"$(cat <<'E'\ndon't (reset) `rm`\nE\n)\"",
            "cat <<E\nreset and rm and curl\nE",
            "cat > notes.txt <<'E'\nrm a.txt; git reset --hard\nE",
            "python3 - <<'E'\nimport os\nprint('rm', 'reset')\nE",
            "git commit -F - <<'E'\nreset the counter, rm the cache\nE",
            "echo ${X}; git status",
            "git -C ${PWD} log --oneline",
            "${VENV}/bin/python -m pytest",
            "echo ${X}; sh -c 'ls'",
            "for f in ${X}; do cat \"$f\"; done",
            "echo \"$(git rev-parse HEAD)\" # rm",
            "echo $((1 + 2)) ${X}",
        ],
    );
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
        assert_eq!(keeps(true, command), expected, "{command}");
    }
}
