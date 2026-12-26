//! A value glued together from literal text and bound names is read or reviewed.
use super::super::super::tests::{controls, decision, github};

const FAILED: &str = "native_command_extension_evaluation_failed";

#[test]
fn a_value_built_from_bound_names_is_read_or_reviewed() {
    let controls = controls(github("enabled", None), false);
    // Every word is spelled here, so each pass is judged as the plain command
    // it runs.
    for command in [
        "for f in one two; do g=src/$f.ts; wc -l $g; done",
        "for f in one two; do g=src/$f.ts && wc -l $g; done",
        "for f in one two; do g=\"src/$f.ts\"; wc -l \"$g\"; done",
        "for f in one two; do g=${f}.ts; wc -l $g; done",
        "for l in a b; do d=src/$l; g=$d/one.ts; wc -l $g; done",
        "for l in a b\ndo\nd=src/$l\ng=$d/one.ts\nwc -l $g\ndone",
    ] {
        let (action, code) = decision(&controls, command);
        assert_eq!(action, "allow", "{command}: {code}");
    }
    for command in [
        "for f in one two; do g=src/${f}.ts; [ -f $g ] && wc -l $g; done",
        "for d in a b; do for f in one two; do g=${d}/${f}_x.ts; wc -l $g; done; done",
        "for f in one two; do g=src/$f.ts; if [ -f $g ]; then wc -l $g; fi; done",
        "for f in one two; do G=src/$f.ts; wc -l $G; done",
        "for f in $(ls src); do g=src/$f; wc -l $g; done",
        "for f in src/*.ts; do g=$f.bak; ls $g; done",
        "while read -r f; do g=src/$f; wc -l $g; done < list.txt",
        "for d in a b; do for f in one two; do g=$d/$f.ts; wc -l $g; done; done",
        "for l in a b; do d=src/$l; f=$(ls -t $d | head -1); wc -l $d/$f; done",
    ] {
        let (action, code) = decision(&controls, command);
        assert_ne!(code, FAILED, "{command}");
        assert_eq!(action, "review", "{command}: {code}");
    }
}

#[test]
fn a_value_that_steers_runs_or_is_not_spelled_keeps_the_failure() {
    let controls = controls(github("enabled", None), false);
    for command in [
        "for d in a b; do PATH=/tmp/$d; ls; done",
        "for d in a b; do LD_PRELOAD=/tmp/$d.so; ls; done",
        "for d in a b; do BASH_ENV=/tmp/$d; ls; done",
        "for d in a b; do IFS=x$d; ls; done",
        "for d in a b; do X=/tmp/$d gh pr merge 17; done",
        // The built value names a program.
        "for f in one two; do g=./tools/$f; $g --force; done",
        "for f in one two; do g=./tools/$f; ${g} --force; done",
        "for X in dock; do g=${X}er; $g ps; done",
        "for X in dock; do find . -exec ${X}er ps {} +; done",
        "for X in dock; do env g=${X}er make; done",
        "for X in dock; do g=a; find . -exec ${X}er ps {} +; done",
        // The text never sets the source, or only a branch or a child does.
        "for f in one two; do g=src/$other; wc -l $g; done",
        "for f in one two; do if test -f a; then d=x; fi; g=src/$d; wc -l $g; done",
        "for f in one two; do (d=x); g=src/$d; wc -l $g; done",
        "for f in one two; do true && d=x; g=src/$d; wc -l $g; done",
        "for f in one two; do d=x | cat; g=src/$d; wc -l $g; done",
        "for f in one two; do d=x; done; for f in a b; do g=src/$d; wc -l $g; done",
        // Not plain text around plain names.
        "for f in one two; do g=~$f; wc -l $g; done",
        "for f in one two; do g=src/${f@P}; wc -l $g; done",
        "for f in one two; do g=src/${!f}; wc -l $g; done",
    ] {
        let (action, code) = decision(&controls, command);
        assert_eq!(
            (action.as_str(), code.as_str()),
            ("block", FAILED),
            "{command}"
        );
    }
}

/// A name a loop builds never lowers the stop of the command it reaches.
#[test]
fn a_built_value_keeps_the_stop_of_what_it_reaches() {
    let controls = controls(github("enabled", None), false);
    for command in [
        "for f in one two; do g=src/$f; rm -rf $g; done",
        "for f in one two; do g=src/$f; gh pr merge $g --admin; done",
        "for f in one two; do g=tools/$f.sh; bash $g; done",
        "for f in one two; do g=src/$f; cat notes.txt > $g; done",
    ] {
        assert_ne!(decision(&controls, command).0, "allow", "{command}");
    }
}

#[test]
fn a_keyword_opens_a_value_only_where_a_statement_starts() {
    for (text, opens) in [
        ("for f in a; do g=x${f}y; done", true),
        ("if a; then g=x${f}y; fi", true),
        ("if a\nthen g=x${f}y; fi", true),
        ("tool do g=x${f}y", false),
        ("tool then g=x${f}y", false),
        ("redo g=x${f}y", false),
    ] {
        let at = text.find('$').unwrap();
        assert_eq!(super::starts_a_statement_value(text, at), opens, "{text}");
    }
}

#[test]
fn a_wide_space_in_front_of_a_value_is_read_whole() {
    for space in ['\u{2003}', '\u{a0}', '\u{3000}'] {
        let text = format!("echo a{space}g=src/$f");
        let at = text.find('$').unwrap();
        assert!(!super::starts_a_statement_value(&text, at), "{space:?}");
    }
}
