//! Two substitutions in one command reach review the way either does alone,
//! and a program name the text does not spell stays an evaluation failure.
use super::super::tests::{controls, decision, github};
use super::as_operands;

const FAILED: &str = "native_command_extension_evaluation_failed";

#[test]
fn a_second_substitution_in_a_command_reaches_a_person() {
    for command in [
        r#"echo "$(cat a) $(gh pr merge 2)""#,
        r#"for n in 1 2; do echo "$(gh pr merge $n) $(gh pr view $n)"; done"#,
        r#"for f in a/*.json; do echo "$(basename "$f") $(cat "$f")"; done"#,
        r#"for f in a/*.json; do echo $(cat "$f") $(cat "$f"); done"#,
        r#"s="$(cat a) $(gh pr view 1)"; gh pr merge 1"#,
        "gh pr merge $(cat a) $(cat b)",
        r#"for n in 1 2; do echo "$n $(gh pr checks $n --jq 'group_by(.)|map("\(.[0])=\(length)")')"; done"#,
        r#"gh pr comment 1 --body "$(cat a) [x] $(cat b)""#,
        // Past the program, the name of a builtin is an argument.
        r#"echo hash "$(cat a) $(cat b)""#,
        "echo trap $(cat a) $(cat b)",
        r#"cat x && printf '%s' alias "$(cat a)" "$(cat b)""#,
    ] {
        let (action, reason) = decision(&controls(github("enabled", None), false), command);
        assert_ne!(reason, FAILED, "{command}");
        assert_ne!(action, "block", "{command}");
    }
}

#[test]
fn a_program_the_text_does_not_spell_stays_refused() {
    for command in [
        "$(cat a) $(cat b)",
        "x$(cat a) $(cat b)",
        "A=$(cat a) $(cat b)",
        "A=$(cat a) $X",
        "< $(cat a) $X",
        "> x $(cat a) $X",
        "command $(cat a) $(cat b)",
        "nohup $(cat a) $(cat b)",
        "env $(cat a) $(cat b)",
        "nice $(cat a) $(cat b)",
        "timeout 5 $(cat a) $(cat b)",
        "xargs $(cat a) $(cat b) < x",
        r#"find . -exec $(cat a) $(cat b) \;"#,
        r#"eval "$(cat a) $(cat b)""#,
        r#"bash -c "$(cat a) $(cat b)""#,
        r#"echo "$(cat a) $($X b)""#,
        r#"echo "$(cat a) $('x'$X b)""#,
        r#"trap "$(cat a) $(cat b)" EXIT"#,
        r#"tr""ap "$(cat a) $(cat b)" EXIT"#,
        r#"t"ra"p "$(cat a) $(cat b)" EXIT"#,
        r#"\trap "$(cat a) $(cat b)" EXIT"#,
        r#"tr'a'p "$(cat a) $(cat b)" EXIT"#,
        r#"command tr'a'p "$(cat a) $(cat b)" EXIT"#,
        "coproc $(cat a) $(cat b)",
        "coproc job $(cat a) $(cat b)",
        r#"co""proc $(cat a) $(cat b)"#,
        r#"mapfile -c 1 -C "$(cat a) $(cat b)" rows < in"#,
        r#"compgen -C "$(cat a) $(cat b)""#,
        r#"command trap "$(cat a) $(cat b)" EXIT"#,
        r#"builtin trap -- "$(cat a) $(cat b)" EXIT"#,
        r#"command -- trap "$(cat a) $(cat b)" EXIT"#,
        r#"time -p trap "$(cat a) $(cat b)" EXIT"#,
        r#"eval trap "$(cat a) $(cat b)" EXIT"#,
        r#">&f trap "$(cat a) $(cat b)" EXIT"#,
        r#"2>&1 trap "$(cat a) $(cat b)" EXIT"#,
        r#"2>|f trap "$(cat a) $(cat b)" EXIT"#,
        r#">| f trap "$(cat a) $(cat b)" EXIT"#,
        "echo $(cat a) $(cat b); $X $(cat c)",
        "echo $(cat a) $(cat b)\n$(cat c)",
        "echo $(cat a) # \"\n$(cat b) $(cat c) # \"",
    ] {
        let (action, reason) = decision(&controls(github("enabled", None), false), command);
        assert_eq!(
            (action.as_str(), reason.as_str()),
            ("block", FAILED),
            "{command}"
        );
    }
}

#[test]
fn a_substitution_a_runner_may_run_is_not_an_operand() {
    for text in [
        "sudo $(echo rm) x",
        "sudo -u me $(echo rm) x",
        "/usr/bin/sudo $(echo rm) x",
        r#"su""do $(echo rm) x"#,
        "timeout 5 $(echo rm) x",
        "xargs $(echo rm)",
        r"find . -exec $(echo rm) x \;",
        r"find . -name x -okdir $(echo rm) x \;",
    ] {
        assert!(as_operands(text).is_none(), "{text}");
        assert!(!super::super::bounds_its_owners(text, ""), "{text}");
    }
}

#[test]
fn an_option_or_a_redirect_before_the_program_hides_no_substitution() {
    for text in [
        "command -- sudo $(echo rm) x",
        "time -p sudo $(echo rm) x",
        "eval sudo $(echo rm) x",
        "exec -a name $(echo rm) x",
        "noglob $(echo rm) x",
        "2>&1 $(echo printf) $(echo SAFE)",
        ">&f $(echo printf) $(echo SAFE)",
        "2>|f $(echo printf) $(echo SAFE)",
        "A=1 2>&1 $(echo printf) $(echo SAFE)",
        r"echo \>& $(echo printf) $(echo SAFE)",
        "echo 2>&1; $(echo printf) $(echo SAFE)",
        "find . 2>&1 -exec $(echo rm) x",
    ] {
        assert!(as_operands(text).is_none(), "{text}");
    }
}

#[test]
fn a_word_a_named_program_only_prints_leaves_its_operands_alone() {
    for text in [
        r#"echo -exec "$(cat a) $(cat b)""#,
        r#"echo sudo "$(cat a) $(cat b)""#,
        r#"command echo sudo trap "$(cat a) $(cat b)""#,
        r#"echo hi 2>&1 "$(cat a) $(cat b)""#,
        r#"echo >&2 "$(cat a) $(cat b)""#,
    ] {
        assert!(as_operands(text).is_some(), "{text}");
    }
}

#[test]
fn the_reader_moves_each_inner_command_to_its_own_statement() {
    assert_eq!(
        as_operands(r#"echo "$(cat a) $(gh b)" $X"#).as_deref(),
        Some("cat a\ngh b\necho \"___\" $X")
    );
    for text in [
        "echo $X",
        "$(cat a)",
        "echo $(cat $(ls))",
        "echo $((1 + 2))",
        "echo $(cat a # b)",
        "echo $(case x in a) echo b;; esac)",
        "echo `date` $(cat a)",
        "echo \"$(cat a)",
        "cat <<E $(cat a)",
    ] {
        assert_eq!(as_operands(text), None, "{text}");
    }
}
