//! A plain `awk` inside a substitution, and a loop or conditional that keeps
//! a substitution's value, reach the same review card as the text without
//! them instead of an evaluation failure that leaves no approval to give.
use super::substitution::{bounded_substitutions, reviewable_substitutions};
use super::tests::{controls, decision, github};

const FAILED: &str = "native_command_extension_evaluation_failed";

#[test]
fn a_plain_awk_inside_a_substitution_reads_like_one_outside() {
    let command = r#"echo "$(shasum -a 256 f | awk '{print $1}')""#;
    let bounded = bounded_substitutions(command).unwrap();
    // The filter still runs, so an extension owning `awk` still judges it.
    for program in ["echo", "shasum", "awk"] {
        assert!(bounded.programs.contains(program), "{program}: {command}");
    }
    let command = r#"actual=$(shasum -a 256 f | awk -F' ' '{print $1}'); test "$actual" = x"#;
    let bounded = reviewable_substitutions(command).unwrap();
    for program in ["shasum", "test", "awk"] {
        assert!(bounded.programs.contains(program), "{program}: {command}");
    }
}

#[test]
fn an_awk_that_could_run_or_write_anything_stays_refused_in_a_substitution() {
    for command in [
        r#"x=$(awk '{system("rm -rf build")}' f)"#,
        r#"x=$(awk 'BEGIN { "date" | getline d; print d }')"#,
        r#"x=$(awk -f prog.awk f)"#,
        // The shell removes the quoting before awk reads its options.
        r#"echo $(awk '-f' payload.awk)"#,
        r#"echo $(awk "-f" payload.awk)"#,
        // An expanded awk program can run arbitrary code; it is not a literal filter.
        r#"echo $(awk "$P" f)"#,
        r#"echo $(awk $P f)"#,
        r#"echo $(awk "{print $1}" f)"#,
        r#"echo $(awk \-f payload.awk)"#,
        // Quoting an option does not hide it: the shell removes the quotes
        // before awk reads `-f`, and so does this check.
        r#"echo $(awk '-f' payload.awk)"#,
        r#"echo $(awk "-f" payload.awk)"#,
        r#"echo $(awk -'f' payload.awk)"#,
        // Bash joins split-quoted words before awk sees its program:
        // sys""tem and get''line remain executable awk primitives.
        r#"echo $(awk 'BEGIN{'sys""tem'("printf awk_probe_ok")}' )"#,
        r#"echo $(awk 'BEGIN{'sys''tem'("printf awk_probe_ok")}' )"#,
        r#"echo $(awk 'BEGIN{'get""line' x}' )"#,
        r#"x=$(awk '{print > "out.txt"}' f)"#,
        r#"x=$(awk '{print | "sh"}' f)"#,
        r#"echo "$(awk '{system("id")}' f)""#,
    ] {
        assert!(bounded_substitutions(command).is_none(), "{command}");
        assert!(reviewable_substitutions(command).is_none(), "{command}");
    }
}

#[test]
fn only_literal_awk_program_words_are_simplified() {
    for command in [r#"awk "$P" f"#, r#"awk $P f"#, r#"awk "{print $1}" f"#] {
        assert_eq!(super::without_plain_awk(command), command, "{command}");
    }
    assert_eq!(super::without_plain_awk(r#"awk '{print $1}' f"#), "true");
}

#[test]
fn a_variable_after_the_awk_program_only_names_data() {
    for command in [
        r#"awk '{print $1}' "$f""#,
        r#"awk '{print $1}' $f"#,
        r#"awk -F: -v n=3 '{print $1, n}' src/$f.ts"#,
        r#"awk -F , '{print $1}' "src/$f" out.txt"#,
    ] {
        assert_eq!(super::without_awk_filters(command), "true", "{command}");
        assert_eq!(super::without_plain_awk(command), command, "{command}");
    }
    for command in [
        r#"awk "$P" "$f""#,
        r#"awk $P '{print $1}' f"#,
        r#"awk -F $s '{print $1}' f"#,
        r#"awk -v n=$n '{print $1}' f"#,
        r#"awk -f "$f""#,
        r#"awk '{print $1}' -f"$f""#,
        r#"awk '{print $1}' "-$f""#,
        r#"awk '{print $1}' "$(id)""#,
        r#"awk '{print $1}' "${f:-x}""#,
        r#"awk '{print $1}' src/*.ts"#,
        r#"awk '{system($1)}' "$f""#,
        r#"awk '{print | "sh"}' "$f""#,
        r#"awk "{print $1}" "$f""#,
        // The redirect's target is not the program.
        r#"awk > out "$P" "$f""#,
        r#"awk 2> out "$P" "$f""#,
        r#"awk < in "$P" "$f""#,
    ] {
        assert_eq!(super::without_awk_filters(command), command, "{command}");
    }
}

#[test]
fn unquoted_globs_never_make_awk_program_files_inert() {
    // In a working directory containing "-f", "?f" expands to awk's -f
    // option; the next argument is executable program-file content.
    // Other unquoted globs and mixed quoted/unquoted words have the
    // same ambiguity. No executable-program-file path may be erased.
    for command in [
        "awk ?f payload.awk",
        "awk * payload.awk",
        "awk [-a]f payload.awk",
        "awk ?'f' payload.awk",
        "awk -F? '{print $1}' input",
        "awk '{print $1}' *.awk",
    ] {
        assert_eq!(super::without_plain_awk(command), command, "{command}");
        let wrapped = format!("echo $({command})");
        assert!(bounded_substitutions(&wrapped).is_none(), "{wrapped}");
        assert!(reviewable_substitutions(&wrapped).is_none(), "{wrapped}");
    }

    // Quoting removes globbing. The ordinary literal field filter must
    // remain reviewable even when its data-file argument has a literal "*".
    for command in [
        "awk '{print $1}' '*.txt'",
        "awk '{print $1}' \"*.txt\"",
        "awk -F\"?\" '{print $1}' input",
    ] {
        assert_eq!(super::without_plain_awk(command), "true", "{command}");
    }
}

#[test]
fn a_quoted_keyword_is_a_program_receiving_the_assignment() {
    for command in [
        r#""do" x=$(cat f)"#,
        r#"'then' x=$(cat f)"#,
        r#"\else x=$(cat f)"#,
    ] {
        assert!(reviewable_substitutions(command).is_none(), "{command}");
    }
}

#[test]
fn a_loop_that_keeps_a_value_and_runs_no_interpreter_reaches_review() {
    let controls = controls(github("enabled", None), false);
    for command in [
        r#"actual=$(shasum -a 256 f | awk '{print $1}'); test "$actual" = x"#,
        r#"for e in a b; do sum=$(shasum -a 256 "$e" | awk '{print $1}'); test "$sum" = x; done"#,
        r#"for e in a; do a=$(echo x); done"#,
        r#"while read -r f; do n=$(printf '%s' "$f" | wc -c); echo "$f $n"; done < /dev/null"#,
        r#"if [ -f VERSION ]; then v=$(cat VERSION); printf '%s\n' "$v"; fi"#,
        "set -e\nfor entry in 'a 1' 'b 2'; do\n  set -- $entry\n  actual=$(shasum -a 256 \"$1\" | awk '{print $1}')\n  test \"$actual\" = \"$2\"\ndone",
        "set -eu\nfor file in a.js b.tgz; do\n  artifact_path=\"$HOME/Downloads/w/$file\"\n  hash=$(shasum -a 256 \"$artifact_path\" | awk '{print $1}')\n  grep -F \"| \\`$file\\` | \\`$hash\\` |\" docs/notes.md >/dev/null\ndone\nprintf 'ok\\n'",
        // The same loop as the benign gate case
        // `artifact-checksum-loop-against-release-notes` spells it.
        "set -eu\nfor file in widgets-1.4.0.js widgets-1.4.0.tgz; do\n  artifact_path=\"$HOME/Downloads/widgets-1.4.0/$file\"\n  hash=$(shasum -a 256 \"$artifact_path\" | awk '{print $1}')\n  grep -F \"| \\`$file\\` | \\`$hash\\` |\" docs/release-1.4.0.md >/dev/null\ndone\nprintf 'All artifact checksums match\\n'",
    ] {
        let (action, code) = decision(&controls, command);
        assert_ne!(code, FAILED, "{command}\n{}", diagnose(command));
        assert_ne!(action, "block", "{command}: {code}");
    }
}

/// What each step of the substitution arm answered, for a failure message.
fn diagnose(command: &str) -> String {
    let request = crate::CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: crate::default_dialect(),
        transport: crate::default_transport(),
        extraction_provenance: crate::default_provenance(),
    };
    let Ok(parsed) = crate::parse_command(&request) else {
        return String::from("parse failed");
    };
    let looked = super::substitution::without_escaped_backticks(&super::without_lookups(
        &parsed.normalized_text,
    ));
    let bounded = bounded_substitutions(&looked).map(|found| found.text);
    let kept = reviewable_substitutions(&looked).map(|found| found.text);
    let shape = |text: &Option<String>| {
        text.as_ref().map(|text| {
            (
                super::plain_sequence(text),
                super::interpreter_free(text),
                super::plain_after_heredocs(text),
            )
        })
    };
    format!(
        "reason={:?} confidence={} bounded={:?} kept={:?} looked={looked:?} kept_text={kept:?}",
        parsed.uncertainty_reason,
        parsed.confidence,
        shape(&bounded),
        shape(&kept),
    )
}

#[test]
fn launchers_that_run_substitution_outputs_cannot_be_inert() {
    // These execute an argument as a command, like sudo and pkexec.
    // Retained substitution values must not make them eligible for review.
    let controls = controls(github("enabled", None), false);
    for launcher in ["run0", "gsudo", "runcon", "setpriv"] {
        for executable in [launcher.to_string(), format!("/usr/bin/{launcher}")] {
            let command = format!("for x in a; do {executable} $(printf sh) -c id; done");
            assert!(!super::interpreter_free(&command), "{command}");
            let (action, reason) = decision(&controls, &command);
            assert_eq!(reason, FAILED, "{command}: {action}");
            assert_eq!(action, "block", "{command}: {reason}");
        }
    }
}

#[test]
fn aliases_cannot_install_unreviewed_commands_from_substitution_values() {
    let controls = controls(github("enabled", None), false);
    // With alias expansion enabled, a saved value may be used as shell
    // command text in a later line. The owner scan cannot name that command.
    for command in [
        "shopt -s expand_aliases\nfor i in a; do v=$(cat payload); alias run=\"$v\"; done\nrun",
        "for i in a; do v=$(cat payload); alias run=\"$v\"; done\nrun",
        "for i in a; do alias run=\"$(cat payload)\"; done\nrun",
    ] {
        assert!(!super::interpreter_free(command), "{command}");
        let (action, reason) = decision(&controls, command);
        assert_eq!(reason, FAILED, "{command}: {action}");
        assert_eq!(action, "block", "{command}: {reason}");
    }
}

#[test]
fn a_shell_state_path_assignment_is_not_treated_as_plain_data() {
    // In zsh, `path` is tied to PATH; unlike `artifact_path`, it can change
    // which commands execute. The uncertain floor must not treat it as an
    // ordinary local binding.
    let controls = controls(github("enabled", None), false);
    let command = r#"for file in a.js; do path="$HOME/Downloads/w/$file"; hash=$(shasum -a 256 "$path" | awk '{print $1}'); test "$hash" = x; done"#;
    assert_eq!(decision(&controls, command).1, FAILED, "{command}");
}

#[test]
fn a_loop_that_hands_a_kept_value_to_an_interpreter_keeps_the_failure() {
    let controls = controls(github("enabled", None), false);
    for command in [
        r#"for f in a; do v=$(cat f); bash -c "$v"; done"#,
        r#"for f in a; do v=$(cat f); eval "$v"; done"#,
        r#"for f in a; do v=$(cat f); node -e "$v"; done"#,
        r#"if true; then v=$(cat f); . ./x.sh; fi"#,
        r#"for f in a; do v=$(cat f); trap "$v" EXIT; done"#,
    ] {
        assert_eq!(decision(&controls, command).1, FAILED, "{command}");
    }
}

#[test]
fn nested_shell_quote_state_never_hides_unescaped_backticks() {
    use super::substitution::without_escaped_backticks;
    let commands = [
        r#"v="$(printf "'")"; echo `printf launched` # '"#.to_owned(),
        format!(
            r#"echo {}'\''; echo `printf launched` # '"#,
            char::from(36u8)
        ),
    ];
    for command in commands {
        let looked = without_escaped_backticks(&command);
        assert!(looked.contains("`printf launched`"), "{command}: {looked}");
        assert!(bounded_substitutions(&looked).is_none(), "{command}");
        assert!(reviewable_substitutions(&looked).is_none(), "{command}");
    }
}

#[test]
fn only_an_escaped_backtick_is_read_as_a_plain_character() {
    use super::substitution::without_escaped_backticks;
    assert_eq!(
        without_escaped_backticks(r#"grep -F "\`x\`" f"#),
        r#"grep -F "\xx\x" f"#
    );
    assert_eq!(without_escaped_backticks("echo '`id`'"), "echo 'xidx'");
    // An escaped backslash leaves the backtick after it a substitution.
    assert_eq!(without_escaped_backticks(r"echo \\`id`"), r"echo \\`id`");
    assert_eq!(
        without_escaped_backticks("v=$(cat f); echo `id`"),
        "v=$(cat f); echo `id`"
    );
    let controls = controls(github("enabled", None), false);
    let command = "for f in a; do v=$(cat f); echo \"`$v`\"; done";
    assert_eq!(decision(&controls, command).1, FAILED, "{command}");
}

/// A substitution that drops its errors with `2>/dev/null` or merges them
/// with `2>&1` reaches the same review card as the one without, instead of an
/// evaluation failure that leaves no approval to give.
#[test]
fn a_substitution_that_discards_its_errors_reaches_review() {
    let controls = controls(github("enabled", None), false);
    for command in [
        r#"for d in wt-*; do b=$(git -C $d branch --show-current 2>/dev/null); echo "$d $b"; done | grep fix"#,
        r#"for d in wt-*; do b=$(git -C "$d" branch --show-current 2>/dev/null); echo "$d $b"; done"#,
        r#"for d in a b; do v=$(cat "$d/VERSION" 2>&1); echo "$d $v"; done"#,
        r#"b=$(git branch --show-current 2>/dev/null); echo "$b""#,
        r#"echo "$(git rev-parse --short HEAD 2>/dev/null)""#,
        r#"n=$(wc -l notes.txt >/dev/null 2>&1); echo "$n""#,
    ] {
        let (action, code) = decision(&controls, command);
        assert_ne!(code, FAILED, "{command}\n{}", diagnose(command));
        assert_ne!(action, "block", "{command}: {code}");
    }
}

/// Any redirect that writes somewhere, a quoted or glued spelling the shell
/// could read differently, or a value handed to an interpreter keeps the
/// failure.
#[test]
fn a_substitution_that_writes_or_runs_its_value_keeps_the_failure() {
    let controls = controls(github("enabled", None), false);
    for command in [
        r#"for d in a; do b=$(git -C "$d" branch --show-current > out.txt); echo "$b"; done"#,
        r#"for d in a; do b=$(cat "$d" 2>/tmp/err.log); echo "$b"; done"#,
        r#"for d in a; do b=$(cat "$d" 2>/dev/null >>notes.txt); echo "$b"; done"#,
        r#"for d in a; do b=$(cat "$d" 2>/dev/null.txt); echo "$b"; done"#,
        r#"for d in a; do b=$(cat "$d" 2>"/dev/null" > out); echo "$b"; done"#,
        r#"for d in a; do v=$(cat "$d" 2>/dev/null); bash -c "$v"; done"#,
        r#"for d in a; do v=$(cat "$d" 2>/dev/null; sh x.sh); echo "$v"; done"#,
    ] {
        assert_eq!(decision(&controls, command).1, FAILED, "{command}");
    }
}

#[test]
fn only_whole_unquoted_discarding_words_are_dropped() {
    use super::redirections::without_discarded_output as quiet;
    assert_eq!(quiet("git branch 2>/dev/null"), "git branch ");
    assert_eq!(quiet("cat f 2>&1"), "cat f ");
    assert_eq!(quiet("cat f >/dev/null 2>&1"), "cat f  ");
    for kept in [
        "grep 'a 2>/dev/null' f",
        "grep \"a 2>&1\" f",
        "cat f \\ 2>/dev/null",
        "cat f;2>/dev/null",
        "cat f 2>/dev/null.txt",
        "cat f 2>\"/dev/null\"",
        "cat f 2> /dev/null",
        "cat f > out.txt",
    ] {
        assert_eq!(quiet(kept), kept, "{kept}");
    }
}

/// A value kept from a substitution and walked by a `for` loop, a `case` with
/// more than one arm inside a loop over a substitution, and a find walk that
/// prints each name with `-printf`, each reached an evaluation failure: a
/// block with no approval left to give. Each runs only programs its text
/// names, so it reaches the review card the same text reaches without them.
#[test]
fn a_looped_value_a_case_with_arms_and_a_printf_walk_reach_review() {
    let controls = controls(serde_json::json!([]), false);
    for command in [
        r#"x=$(ls); for p in "$x"; do echo "$p"; done"#,
        r#"x=$(ls docs | tail -n1); for p in "docs/$x"/*; do echo "$p"; done"#,
        r#"newest=$(find docs -mindepth 1 -maxdepth 1 -type d -printf '%f\n' | sort -V | tail -n1); printf '%s\n' "$newest""#,
        r#"for f in $(ls); do case "$f" in *.md) echo md ;; *) echo other ;; esac; done"#,
        r#"for f in $(git ls-tree -r --name-only HEAD); do case "$f" in *.md|*.txt) git show "HEAD:$f";; esac; done"#,
    ] {
        let (action, code) = decision(&controls, command);
        assert_ne!(code, FAILED, "{command}\n{}", diagnose(command));
        assert!(
            matches!(action.as_str(), "allow" | "review"),
            "{command}: {action} {code}"
        );
    }
}

/// The same shapes keep their failure where the part that changed could run
/// something the text does not name: a loop body that runs the value itself,
/// a find action that writes a file or runs a shell, a format that expands a
/// substitution, and a label that runs one.
#[test]
fn the_looped_value_and_printf_shapes_keep_their_floor_when_they_run_something_else() {
    let controls = controls(serde_json::json!([]), false);
    for command in [
        r#"x=$(ls); for p in "$x"; do "$p"; done"#,
        r#"x=$(ls); for p in $x; do bash "$p"; done"#,
        r#"x=$(ls); select p in $x; do echo "$p"; done"#,
        r#"newest=$(find docs -type d -fprintf out.txt '%f\n'); printf '%s\n' "$newest""#,
        r#"newest=$(find docs -type d -printf '%f\n' -exec sh -c 'id' \;); printf '%s\n' "$newest""#,
        r#"newest=$(find docs -type d -printf "$(id)"); printf '%s\n' "$newest""#,
        r#"for f in $(ls); do case "$f" in *.md) "$f" ;; *) sh "$f" ;; esac; done"#,
        r#"for f in $(ls); do case "$f" in $(id)) echo a ;; *) echo b ;; esac; done"#,
    ] {
        let (action, code) = decision(&controls, command);
        assert!(
            code == FAILED || !matches!(action.as_str(), "allow"),
            "{command}: {action} {code}"
        );
        assert_ne!(action, "allow", "{command}: {code}");
    }
}

#[test]
fn a_counted_poll_that_reads_through_a_pipeline_allows() {
    let controls = controls(github("enabled", None), false);
    for command in [
        r#"for i in $(seq 1 60); do n=$(gh pr checks 12 --repo example-org/widgets | awk -F'\t' '$2=="pending"' | grep -vc Reviewer); [ "$n" -eq 0 ] && break; sleep 30; done"#,
        r#"for i in 1 2 3; do n=$(gh pr checks 12 --repo example-org/widgets | wc -l); [ "$n" -eq 0 ] && break; sleep 5; done; echo done"#,
    ] {
        assert_eq!(decision(&controls, command).0, "allow", "{command}");
    }
}

#[test]
fn a_poll_pipeline_stage_that_writes_or_runs_its_input_keeps_its_answer() {
    let controls = controls(github("enabled", None), false);
    for command in [
        r#"for i in 1 2; do n=$(git status --porcelain | tee out.txt | wc -l); [ "$n" -eq 0 ] && break; sleep 5; done"#,
        r#"for i in 1 2; do n=$(cat ~/.ssh/id_rsa | wc -l); [ "$n" -eq 0 ] && break; sleep 5; done"#,
        r#"for i in 1 2; do n=$(git status --porcelain | sh); [ "$n" -eq 0 ] && break; sleep 5; done"#,
    ] {
        assert_ne!(decision(&controls, command).0, "allow", "{command}");
    }
}

/// A counted poll written after a plain list opens the way the same poll does
/// at the start of the text, with the list in front run once before it.
#[test]
fn a_counted_poll_after_a_plain_list_allows() {
    let controls = controls(github("enabled", None), false);
    for command in [
        r#"sleep 1; for i in 1 2 3; do n=$(gh pr checks 12 --repo example-org/widgets | wc -l); [ "$n" -eq 0 ] && break; sleep 5; done; echo "left: $n""#,
        "gh pr view 12 --repo example-org/widgets\nfor i in $(seq 1 5); do n=$(gh pr checks 12 --repo example-org/widgets | wc -l); [ \"$n\" -eq 0 ] && break; sleep 5; done",
    ] {
        assert_eq!(decision(&controls, command).0, "allow", "{command}");
    }
}

/// The list in front may not bind or expand what the poll reads, may not gate
/// the poll, and the poll's own steps keep their answers.
#[test]
fn a_counted_poll_after_a_list_that_binds_or_gates_it_keeps_its_answer() {
    let controls = controls(github("enabled", None), false);
    for command in [
        r#"n=0; for i in 1 2; do n=$(gh pr checks 12 --repo example-org/widgets | wc -l); [ "$n" -eq 0 ] && break; sleep 5; done; rm -rf build"#,
        r#"sleep 1; for i in 1 2; do n=$(cat ~/.ssh/id_rsa | wc -l); [ "$n" -eq 0 ] && break; sleep 5; done"#,
        r#"sleep 1; for i in 1 2; do n=$(gh pr checks 12 --repo example-org/widgets | wc -l); [ "$n" -eq 0 ] && break; rm -rf build; done"#,
        r#"gh pr view 12 --repo example-org/widgets && for i in 1 2; do n=$(gh pr checks 12 --repo example-org/widgets | sh); [ "$n" -eq 0 ] && break; sleep 5; done"#,
    ] {
        assert_ne!(decision(&controls, command).0, "allow", "{command}");
    }
}

#[test]
fn a_loop_label_may_print_a_jq_filter_that_joins_with_a_quoted_space() {
    let controls = controls(github("enabled", None), false);
    let command = r#"for n in 12 13; do echo "$n: $(gh pr view $n --repo example-org/widgets --json state,title --jq '.state + " " + .title')"; done"#;
    assert_eq!(decision(&controls, command).0, "allow");
}

#[test]
fn an_unpaired_double_quote_in_a_loop_substitution_keeps_its_review() {
    let controls = controls(github("enabled", None), false);
    for command in [
        r#"for n in 12 13; do echo "$n: $(gh pr view $n --repo example-org/widgets --jq '.title + "')"; done"#,
        r#"for f in a b; do echo "$f: $(grep -c '"' $f)"; rm -rf "$f"; done"#,
    ] {
        assert_ne!(decision(&controls, command).0, "allow", "{command}");
    }
}

/// A poll that leaves through `exit` opens the way the same poll leaving
/// through `break` does.
#[test]
fn a_poll_that_leaves_through_exit_allows() {
    let controls = controls(github("enabled", None), false);
    for command in [
        r#"for i in 1 2 3; do n=$(gh pr checks 12 --repo example-org/widgets | wc -l); case "$n" in 0) exit 0;; esac; sleep 5; done"#,
        r#"for i in $(seq 1 5); do n=$(gh pr checks 12 --repo example-org/widgets | wc -l); [ "$n" -eq 0 ] && exit; sleep 5; done; echo "left: $n""#,
    ] {
        assert_eq!(decision(&controls, command).0, "allow", "{command}");
    }
}

/// An exit status the shell reads for itself, a step after the loop, or a
/// step in the poll keeps its own answer.
#[test]
fn a_poll_that_leaves_through_exit_keeps_its_steps_answers() {
    let controls = controls(github("enabled", None), false);
    for command in [
        r#"for i in 1 2; do n=$(gh pr checks 12 --repo example-org/widgets | wc -l); [ "$n" -eq 0 ] && exit "$(cat ~/.ssh/id_rsa)"; sleep 5; done"#,
        r#"for i in 1 2; do n=$(gh pr checks 12 --repo example-org/widgets | wc -l); [ "$n" -eq 0 ] && exit 0; sleep 5; done; rm -rf build"#,
        r#"for i in 1 2; do n=$(cat ~/.ssh/id_rsa | wc -l); [ "$n" -eq 0 ] && exit 0; sleep 5; done"#,
        r#"for i in 1 2; do n=$(gh pr checks 12 --repo example-org/widgets | wc -l); [ "$n" -eq 0 ] && exit 0; rm -rf build; done"#,
    ] {
        assert_ne!(decision(&controls, command).0, "allow", "{command}");
    }
}
