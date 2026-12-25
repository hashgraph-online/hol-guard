//! An assignment that copies one inert expansion is read or reviewed.
use super::tests::{controls, decision, github};

const FAILED: &str = "native_command_extension_evaluation_failed";

/// `name=${path##*/}` keeps the last segment of a value the shell already
/// holds. The same copy without braces, `name=$path`, reached review, while the
/// braced spelling, the default and trimming forms, and a pattern holding a
/// space each blocked with no approval to give.
#[test]
fn copying_one_inert_expansion_is_read_or_reviewed() {
    let controls = controls(github("enabled", None), false);
    // The loop spells every word, so the copy is a value the text holds.
    for command in [
        "for f in src/app.py docs/README.md; do name=${f##*/}; echo \"$name\"; done",
        "for f in src/app.py docs/README.md; do dir=\"${f%/*}\"; echo \"$dir\"; done",
        "for b in main release; do ref=${b:-main}; echo \"$ref\"; done",
        "for l in src/a.rs src/b.rs; do j=${l}; echo \"$j\"; done",
        "for l in src/a.rs src/b.rs; do j=${l##*/}; echo \"$j\"; done",
        "for l in src/a.rs src/b.rs; do j=\"${l##*/}\"; wc -l \"$l\"; echo \"$j\"; done",
        "for l in src/a.rs src/b.rs; do d=${l%/*}; ls \"$d\"; done",
        "for l in a b; do v=${l:-none}; echo \"$v\"; done",
    ] {
        let (action, code) = decision(&controls, command);
        assert_eq!(action, "allow", "{command}: {code}");
    }
    // A length, or a pattern holding a space, is not worked out.
    for command in [
        "for f in src/app.py docs/README.md; do n=${#f}; echo \"$n\"; done",
        "for l in src/a.rs src/b.rs; do n=${#l}; echo \"$n\"; done",
        "for l in src/a.rs src/b.rs; do j=${l%% *}; echo \"$j\"; done",
    ] {
        let (action, code) = decision(&controls, command);
        assert_ne!(code, FAILED, "{command}");
        assert_eq!(action, "review", "{command}: {code}");
    }
}

/// A copy trimmed from a literal set earlier in the same text is that literal,
/// so the print is judged on the value the shell computes from it.
#[test]
fn copying_a_trim_of_a_bound_literal_allows() {
    let controls = controls(github("enabled", None), false);
    for command in [
        "REF=abc123:refs/heads/main; SHA=${REF%%:*}; echo \"$SHA\"",
        "SHA=abc123:refs/heads/main; st=${SHA%%:*}; echo \"$st\"",
        "SHA=abc123:refs/heads/main; SHA=${SHA#*:}; echo \"$SHA\"",
        // A loop prints the trimmed word it writes out for each pass.
        "for l in src/a.rs src/b.rs; do echo ${l##*/}; done",
    ] {
        assert_eq!(decision(&controls, command).0, "allow", "{command}");
    }
}

/// The copy changes nothing for an expansion that evaluates, a name a program
/// reads for itself, a value handed to the program beside it, or a command
/// word built from the copy.
#[test]
fn a_copy_that_could_run_or_steer_a_program_keeps_the_failure() {
    let controls = controls(github("enabled", None), false);
    for command in [
        "for l in a b; do j=${l/a/$(gh pr merge 17)}; echo \"$j\"; done",
        "for l in a b; do j=${!l}; echo \"$j\"; done",
        "for l in a b; do j=${l@P}; echo \"$j\"; done",
        "for l in /tmp/bin; do PATH=${l}; ls; done",
        "for l in a b; do j=${l##*/}; $j --force; done",
        "for l in a b; do j=${l##*/}; ${j} --force; done",
        "for l in a b; do X=${l} gh pr merge 17; done",
        "for f in a b; do name=${f/a/$(rm -rf ~/notes)}; echo \"$name\"; done",
        "for f in /tmp/tools; do PATH=${f}; ls; done",
        "for f in a b; do name=${f##*/}; $name --force; done",
        // A copy of a name the text never sets holds a value it does not spell.
        "h=${y##*/}; for f in a b; do cp $f $h/; done",
        "H=${Y}; for f in a b; do cp $f $H/; done",
        // A later `Y=`, an argument that looks like one, a `for` that is only
        // an argument, and a prefix in front of a program bind nothing first.
        "H=${Y}; for f in a b; do cp $f $H/; done; Y=1",
        "H=${Y}; echo Y=unused; for f in a b; do cp $f $H/; done",
        "echo Y=unused; H=${Y}; for f in a b; do cp $f $H/; done",
        "echo for Y; H=${Y}; for f in a b; do cp $f $H/; done",
        "Y=1 true; H=${Y}; for f in a b; do cp $f $H/; done",
        "for f in a b; do cp $f $H/ Y=x; H=${Y}; done",
        // `command` runs `Y=1` as a program, and a subshell, a pipeline side
        // or a backgrounded job sets `Y` in a child that exits.
        "command Y=1; H=${Y}; for f in a b; do cp $f $H/; done",
        "builtin Y=1; H=${Y}; for f in a b; do cp $f $H/; done",
        "(Y=1); H=${Y}; for f in a b; do cp $f $H/; done",
        "( Y=1 ); H=${Y}; for f in a b; do cp $f $H/; done",
        "Y=1 | true; H=${Y}; for f in a b; do cp $f $H/; done",
        "true | Y=1; H=${Y}; for f in a b; do cp $f $H/; done",
        "Y=1 & H=${Y}; for f in a b; do cp $f $H/; done",
        // An assignment the shell may skip, or makes in a child, binds
        // nothing: the side of `&&` or `||` that may not run, a conditional or
        // loop body, and a group or list that is piped or backgrounded.
        "false && Y=dest; H=${Y}; for f in a b; do cp $f $H/; done",
        "true || Y=dest; H=${Y}; for f in a b; do cp $f $H/; done",
        "if false; then Y=dest; fi; H=${Y}; for f in a b; do cp $f $H/; done",
        "if true; then :; else Y=dest; fi; H=${Y}; for f in a b; do cp $f $H/; done",
        "for i in; do Y=dest; done; H=${Y}; for f in a b; do cp $f $H/; done",
        "while false; do Y=dest; done; H=${Y}; for f in a b; do cp $f $H/; done",
        "{ Y=1; } | true; H=${Y}; for f in a b; do cp $f $H/; done",
        "if true; then Y=1; fi | cat; H=${Y}; for f in a b; do cp $f $H/; done",
        "for i in a; do Y=1; done & H=${Y}; for f in a b; do cp $f $H/; done",
        "Y=1 && true & H=${Y}; for f in a b; do cp $f $H/; done",
        // A group or function body on lines of its own: the assignment
        // inside still runs in a fork, or only when the function is called.
        "{\nY=dest\n} | true\nH=${Y}\nfor f in a b; do cp $f $H/; done",
        "f() {\nY=dest\n}\nH=${Y}\nfor f in a b; do cp $f $H/; done",
        "function unused { :; Y=dest; }; H=${Y}; for f in a b; do cp $f $H/; done",
        "f() { Y=dest; }; H=${Y}; for f in a b; do cp $f $H/; done",
        // A line break that continues `&&`, `||`, `|` or a backslash does not
        // end the statement, so the assignment is still the skippable side.
        "false &&\nY=dest; H=${Y}; for f in a b; do cp $f $H/; done",
        "true ||\nY=dest; H=${Y}; for f in a b; do cp $f $H/; done",
        "true |\nY=dest; H=${Y}; for f in a b; do cp $f $H/; done",
        "false && \\\nY=dest; H=${Y}; for f in a b; do cp $f $H/; done",
        // A comment between the operator and the line break, or on a line of
        // its own after it, still continues the statement.
        "false && # note\nY=dest; H=${Y}; for f in a b; do cp $f $H/; done",
        "false &&\n# note\nY=dest; H=${Y}; for f in a b; do cp $f $H/; done",
        "true | # note\nY=dest; H=${Y}; for f in a b; do cp $f $H/; done",
        "false && # note Y=dest; H=${Y}; for f in a b; do cp $f $H/; done",
        // A brace in a comment or as an argument does not close the group.
        "function unused {\n# }\nY=dest\n}\nH=${Y}\nfor f in a b; do cp $f $H/; done",
        "{ # }\nY=dest\n} | true\nH=${Y}\nfor f in a b; do cp $f $H/; done",
        "{ echo }; Y=dest; } | true; H=${Y}; for f in a b; do cp $f $H/; done",
        // An escaped `\;` is an argument too, so the `}` after it is one.
        "{ echo \\; }; Y=dest; } | true; H=${Y}; for f in a b; do cp $f $H/; done",
        "{ echo \\& }; Y=dest; } | true; H=${Y}; for f in a b; do cp $f $H/; done",
        "{ echo ';' }; Y=dest; } | true; H=${Y}; for f in a b; do cp $f $H/; done",
        // A loop variable is bound inside its body only, which may not run.
        "for Y in; do :; done; H=${Y}; for f in a b; do cp $f $H/; done",
        // A quoted brace in a default does not end the expansion, so the
        // copy after it stays in the text the scans read rather than inside a
        // quote the rewrite opened.
        "echo ${f:-'a} b'} ; H=${Y}; for f in a b; do cp $f $H/; done ; echo \"it's\"",
    ] {
        let (action, code) = decision(&controls, command);
        assert!(
            code == FAILED || action == "deny" || action == "block",
            "{command}: {action} {code}"
        );
    }
}

/// An assignment the shell running the copy always makes binds the name: a
/// statement of its own at the top level of the text, on one line or several.
#[test]
fn a_copy_of_a_name_this_shell_sets_reaches_review() {
    let controls = controls(github("enabled", None), false);
    for command in [
        "Y=dest; H=${Y}; for f in a b; do cp $f $H/; done",
        "Y=dest\nH=${Y}\nfor f in a b; do cp $f $H/; done",
        "cd src; Y=dest; H=${Y}; for f in a b; do cp $f $H/; done",
        // A comment on its own line, or after a group that closed, ends nothing.
        "# set the target\nY=dest\nH=${Y}\nfor f in a b; do cp $f $H/; done",
        "{ echo a; } # }\nY=dest\nH=${Y}\nfor f in a b; do cp $f $H/; done",
        // A `#` inside a word starts no comment.
        "echo a#b; Y=dest; H=${Y}; for f in a b; do cp $f $H/; done",
    ] {
        let (action, code) = decision(&controls, command);
        assert_ne!(code, FAILED, "{command}");
        assert_eq!(action, "review", "{command}: {code}");
    }
}

/// The body of `while read` runs with its names set to parts of one line.
#[test]
fn a_copy_of_a_part_of_a_read_line_reaches_review() {
    let controls = controls(github("enabled", None), false);
    for command in [
        r#"while read -r f; do n=${f##*/}; echo "$n"; done < a.txt"#,
        r#"while read f; do n="${f##*/}"; ./rig run "$n"; done < a.txt"#,
        r#"cat a.txt | while read -r f; do n=${f%.py}; ./rig run "$n"; done"#,
        r#"while IFS=' ' read -r a b; do n=${b}; ./rig run "$a" "$n"; done < a.txt"#,
        r#"for f in a b; do MAX="${MAX:-30}"; ./rig run $f $MAX; done"#,
    ] {
        let (action, code) = decision(&controls, command);
        assert_ne!(code, FAILED, "{command}");
        assert_eq!(action, "review", "{command}: {code}");
    }
}

#[test]
fn a_read_line_that_could_run_or_steer_a_program_keeps_the_failure() {
    let controls = controls(github("enabled", None), false);
    for command in [
        "while read -r f; do n=${f##*/}; $n run; done < a.txt",
        "while read -r f; do PATH=${f%/*}; ls; done < a.txt",
        "while read -r f; do N=${f} ./rig run; done < a.txt",
        // Bound by nothing once the loop is over, by an argument, or when
        // another command decides whether the body runs.
        "while read -r f; do ls; done < a.txt; H=${f}; for i in a b; do cp $i $H/; done",
        "for i in a b; do echo while read f; n=${f}; ls $n; done",
        "while read -r f; true; do n=${f}; ls $n; done < a.txt",
        "PATH=${PATH:-/bin}; for f in a b; do ls $f; done",
    ] {
        let (action, code) = decision(&controls, command);
        assert!(
            code == FAILED || action == "deny" || action == "block",
            "{command}: {action} {code}"
        );
    }
}
