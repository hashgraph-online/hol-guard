//! A loop whose body trims, defaults or replaces the loop variable, such as
//! `for f in a.md b.md; do echo "${f%.md}"; done`, is the passes it writes
//! out with each value in place, and is judged as that unrolled text.

use super::for_loop_tests::decide;
use super::for_loop_unroll::unroll;

const ALLOWED: &str = "native_exact_safe_command";

#[test]
fn a_loop_that_trims_its_word_writes_out_each_value() {
    for (looped, unrolled) in [
        (
            "for t in alpha beta; do echo \"${t:--}\"; done",
            "echo \"alpha\"; echo \"beta\"",
        ),
        (
            "for f in README.md; do echo \"== ${f%.md}\"; head -3 \"$f\"; done",
            "echo \"== README\"; head -3 \"README.md\"",
        ),
        (
            "for f in docs/README.md ./README.md; do echo \"${f##*/}\"; done",
            "echo \"README.md\"; echo \"README.md\"",
        ),
        (
            "for d in src/app docs; do echo \"${d%/*}\" \"${d#*/}\" \"${d//src/lib}\"; done",
            "echo \"src\" \"app\" \"lib/app\"; echo \"docs\" \"docs\" \"docs\"",
        ),
    ] {
        assert_eq!(unroll(looped).as_deref(), Some(unrolled), "{looped}");
    }
}

#[test]
fn a_read_only_loop_that_trims_its_word_is_allowed() {
    for command in [
        "for t in alpha beta; do echo \"${t:--}\"; done",
        "for f in README.md; do echo \"== ${f%.md}\"; head -3 \"$f\"; done",
        "for f in docs/README.md ./README.md; do echo \"${f##*/}\"; done",
        "for f in README.txt; do wc -l \"${f%.txt}.md\"; done",
        "for d in src/app docs; do echo \"${d%/*}\" \"${d#*/}\" \"${d//src/lib}\" \"${d:+set}\"; done",
    ] {
        let (action, reason) = decide(command);
        assert_eq!((action.as_str(), reason.as_str()), ("allow", ALLOWED), "{command}");
    }
}

/// The written-out value is judged like any other word: a trim that names a
/// key, an environment file or a home folder to delete keeps its review.
#[test]
fn a_trimmed_word_that_names_a_sensitive_target_keeps_its_review() {
    for command in [
        "for k in id_rsa.pub id_ed25519.pub; do cat ~/.ssh/${k%.pub}; done",
        "for f in .env.bak; do cat \"${f%.bak}\"; done",
        "for d in notes.old; do rm -rf ~/${d%.old}; done",
        "for r in HEAD~1; do cat ${r#HEAD}; done",
        "for f in a; do cat <<EOF\n${f#a}\nEOF\ndone",
    ] {
        let (action, _) = decide(command);
        assert_ne!(action, "allow", "{command}");
    }
}
