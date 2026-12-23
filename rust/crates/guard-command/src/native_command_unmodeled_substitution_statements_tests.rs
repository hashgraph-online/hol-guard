use super::super::super::tests::{controls, decision, github};
use super::statements;

const FAILED: &str = "native_command_extension_evaluation_failed";

fn read(text: &str) -> Option<Vec<String>> {
    statements(text).map(|pieces| {
        pieces
            .iter()
            .map(|piece| piece.trim().to_owned())
            .filter(|piece| !piece.is_empty())
            .collect()
    })
}

#[test]
fn a_substitution_is_a_word_of_the_statement_around_it() {
    for (text, expected) in [
        (
            "[ $(date +%s) -lt $END ]; ls",
            vec!["[ $() -lt $END ]", "date +%s", "ls"],
        ),
        (
            "gh pr view $(cat a | head -1) $T",
            vec!["gh pr view $() $T", "cat a", "head -1"],
        ),
        (
            "(ls $(cat a)) && $(cat b) $T",
            vec!["ls $()", "cat a", "$() $T", "cat b"],
        ),
        ("(ls; pwd) | wc -l", vec!["ls", "pwd", "wc -l"]),
        ("a=$(cat a)$T gh $U", vec!["a=$()$T gh $U", "cat a"]),
    ] {
        assert_eq!(
            read(text),
            Some(expected.into_iter().map(str::to_owned).collect::<Vec<_>>()),
            "{text}"
        );
    }
}

#[test]
fn a_substitution_whose_end_is_unclear_is_refused() {
    for text in [
        "[ $(case a in a) gh pr view $T;; esac) ]",
        "ls $(cat a",
        "ls $(cat a # b) $T",
    ] {
        assert_eq!(read(text), None, "{text}");
    }
}

#[test]
fn a_wait_with_a_deadline_beside_a_lookup_is_reviewed() {
    let controls = controls(github("enabled", None), false);
    for command in [
        "end=$(( $(date +%s) + 60 )); while [ $(date +%s) -lt $end ]; do sleep 5; done; echo \"n $(grep -c ok $f)\"",
        "f=o.log; end=$(( $(date +%s) + 60 )); while [ $(date +%s) -lt $end ]; do grep -q ok $f && break; sleep 5; done; n=$(grep -c ok $f); echo $n",
    ] {
        let (action, reason) = decision(&controls, command);
        assert_ne!(reason, FAILED, "{command}");
        assert_ne!(action, "block", "{command}");
    }
}

#[test]
fn a_program_built_from_a_lookup_keeps_the_failure() {
    let controls = controls(github("enabled", None), false);
    for command in [
        "t=$(cat id); while [ $(date +%s) -lt 9 ]; do $t view 1; done",
        "t=$(cat id); while [ $(date +%s) -lt 9 ]; do $(cat a) $t; done",
        "t=$(cat id); while [ $(date +%s) -lt $t ]; do bash -c \"$t\"; done",
        "t=$(cat id); while [ $(date +%s) -lt $t ]; do eval $t; done",
    ] {
        assert_eq!(decision(&controls, command).1, FAILED, "{command}");
    }
}
