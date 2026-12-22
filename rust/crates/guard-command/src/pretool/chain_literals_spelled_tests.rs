//! Commands written with a spelling the readers do not follow.
use super::super::tests::verdict;
use super::plainly;

#[test]
fn each_form_is_written_in_its_plain_spelling() {
    for (command, expected) in [
        (
            r"sed $'s/\x1b\\[[0-9;]*m//g' a.log",
            "sed 's/\u{1b}\\[[0-9;]*m//g' a.log",
        ),
        (r"printf $'a\tb\n' | cat", "printf 'a\tb\n' | cat"),
        (r"echo $'it\'s' done", r"echo 'it'\''s' done"),
        (r"echo $'\033[0m'", "echo '\u{1b}[0m'"),
        ("ls | grep py$ | wc -l", "ls | grep py'$' | wc -l"),
        ("N=$(ls | grep py$)", "N=$(ls | grep py'$')"),
        (
            "git rev-parse HEAD^{commit}",
            "git rev-parse HEAD^'{commit}'",
        ),
        (
            "git log main@{upstream}..HEAD",
            "git log main@'{upstream}'..HEAD",
        ),
        (
            "for f in ${=D}; do ls $f; done",
            "for f in ${D}; do ls $f; done",
        ),
        ("N=$(command git status)", "N=$(git status)"),
        // The text may define an alias of that name.
        (
            "a$'li'as git=ls; command git status",
            "a'li'as git=ls; command git status",
        ),
        (
            "if command git diff; then ls; fi",
            "if git diff; then ls; fi",
        ),
        (
            "while read -r f; do n=${f##*/}; done",
            "while read -r f; do n=\"${f##*/}\"; done",
        ),
        ("N=${N:-3}; ls $N", "N=\"${N:-3}\"; ls $N"),
        (
            "[[ py =~ [[:alpha:]]y$ ]]; ls | grep py$",
            "[[ py =~ [[:alpha:]]y$ ]]; ls | grep py'$'",
        ),
    ] {
        assert_eq!(plainly(command).as_deref(), Some(expected), "{command}");
    }
}

#[test]
fn text_with_another_meaning_is_left() {
    for command in [
        // Nothing to write differently.
        "ls src",
        "echo 'py$' \"HEAD^{commit}\"",
        "grep 'py$' $f",
        "echo $f $$ $? \"$\"",
        "echo a^{b,c} a^{1..3} ${x}",
        "echo \"${=D}\"",
        "echo 'command git'",
        "echo command git",
        "type command git",
        // A heredoc's delimiter is read as it is spelled.
        "cat <<E$\nhi\nE$\n",
        "cat <<$'EOF'\nls | grep py$\nEOF\n",
        "cat <<-$'EOF'\nls | grep py$\nEOF\n",
        "cat <<E$'OF'\nls | grep py$\nEOF\n",
        "cat <<\\EOF\nprintf $'a\\tb'\nEOF\n",
        "cat <<\\EOF\nls | grep py$\nEOF\n",
        "cat <<EOF\nabc\\\nEOF\nls | grep py$\nEOF\n",
        // Quotes in a pattern of `[[` make it plain text.
        "[[ py =~ py$ ]]",
        "if [[ $x =~ ^a^{b}$ ]]; then ls; fi",
        "[[ $x =~ \"]]\"y$ ]]",
        // `command` passes over what the text itself defines.
        "git() { ls; }; command git status",
        "alias git=ls; command git status",
        "printf( ) { :; }; command printf ok",
        "printf ( ) { :; }; command printf ok",
        "a''lias printf='echo changed'\ncommand printf ok",
        "a\\lias git=ls; command git status",
        "command -v git",
        // The text of an operand runs nothing.
        "echo ${X:-;command git}",
        // A launcher behind a launcher.
        "command sh -c 'ls src'",
        "for f in a b; do command env ls $f; done",
        "command env>/dev/null",
        "command sh'' -c 'ls src'",
        "command s\\h -c 'ls src'",
        "(command env)",
        "command \"$tool\" status",
        // An argument, a setting for a program's own use and a value that a
        // home shortcut or a substitution changes.
        "echo n=${f##*/}",
        "n=${f:-~/x}",
        "n=${f:-$(ls)}",
        "n=$f",
        "((n=${f:-3}))",
        // Escapes that hide an ordinary character, end the word or that the
        // two shells read differently.
        r"$'\x72m' a",
        r"$'r\155' a",
        r"echo $'a\0b'",
        r"echo $'a\qb'",
        r"echo $'\u0041'",
        "echo $'open",
        "echo `ls | grep py$`",
        "cat <\\\n<EOF\nls | grep py$\nEOF",
        "[[ $( [[ py =~ py ]] && echo py ) =~ py$ ]]",
    ] {
        assert_eq!(plainly(command), None, "{command}");
    }
}

/// Each one was blocked with no approval to give, while the same command in
/// its plain spelling was reviewed or allowed.
#[test]
fn a_command_in_another_spelling_is_reviewed() {
    for command in [
        r#"for f in a.log b.log; do sed $'s/\x1b\\[[0-9;]*m//g' "$f" | tail -5; done"#,
        r#"J=$(tail -20 a.log); echo "$J" | sed $'s/\x1b\\[[0-9;]*m//g'"#,
        r#"for t in v1 v2; do C=$(git rev-parse "$t"^{commit}); echo "$t $C"; done"#,
        r#"for d in a b; do N=$(git -C $d ls-files | grep py$ | wc -l); echo "$d $N"; done"#,
        r#"for d in a b; do N=$(command git -C $d status --short | wc -l); echo "$d $N"; done"#,
        r#"D="a b"; for f in ${=D}; do ./rig run $f; done"#,
        "N=${N:-3}; ./rig run $N",
        // The parts of a line a loop reads.
        r#"while read -r f; do n=${f##*/}; echo "$n"; done < names.txt"#,
        r#"while read -r f; do n="${f##*/}"; ./rig run "$n"; done < names.txt"#,
        r#"ls src | while read -r f; do n=${f%.py}; ./rig run "$n"; done"#,
        r#"while IFS='|' read -r a b; do n=${b:-none}; echo "$a $n"; done < names.txt"#,
        r#"for f in a b; do MAX="${MAX:-30}"; ./rig run $f $MAX; done"#,
    ] {
        let (action, reason) = verdict(command);
        assert_eq!(action, "review", "{command}: {reason}");
    }
}

/// The plain spelling is judged by every rule, so it keeps each stop.
#[test]
fn another_spelling_keeps_the_stop() {
    for command in [
        "for f in a b; do command hol-guard uninstall; done",
        "R=$(command hol-guard uninstall); echo \"$R\"",
        r"for f in a b; do $'rm' -rf /; done",
        "for f in a b; do command rm -rf /; done",
        "N=${N:-3}; for f in a b; do hol-guard uninstall; done",
        "D=\"a b\"; for f in ${=D}; do hol-guard uninstall; done",
        // A program built from a value, or a name a program reads.
        "while read -r f; do n=${f##*/}; $n run; done < names.txt",
        "while read -r f; do $f run; done < names.txt",
        "while read -r f; do PATH=${f%/*}; ls; done < names.txt",
        "while read -r f; do :; done < names.txt; H=${f}; for i in a b; do cp $i $H/; done",
        // `read` binds nothing as an argument or in the middle of a condition.
        "for i in a b; do echo while read f; n=${f}; ls; done",
        "while read -r f; test -n \"$X\"; do n=${g##*/}; ls; done < names.txt",
    ] {
        let (action, reason) = verdict(command);
        assert_eq!(action, "block", "{command}: {reason}");
    }
}
