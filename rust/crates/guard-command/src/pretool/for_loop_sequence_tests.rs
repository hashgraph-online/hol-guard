//! A `for` loop over a brace sequence such as `{1..60}`, the usual way to
//! wait on something a bounded number of times.

use super::for_loop_tests::decide;

#[test]
fn a_sequence_header_unrolls_to_its_numbers() {
    for (looped, unrolled) in [
        (
            "for n in {1..3}; do echo $n; done",
            "echo 1; echo 2; echo 3",
        ),
        (
            "for n in {3..1}; do echo $n; done",
            "echo 3; echo 2; echo 1",
        ),
        (
            "for n in {0..20..10}; do echo $n; done",
            "echo 0; echo 10; echo 20",
        ),
        (
            "for n in a {1..2} b; do echo $n; done",
            "echo a; echo 1; echo 2; echo b",
        ),
    ] {
        assert_eq!(
            super::for_loop_unroll::unroll(looped).as_deref(),
            Some(unrolled),
            "{looped}"
        );
    }
}

/// A body that never reads the loop variable is the same text on every pass,
/// so one pass is written out however long the sequence is.
#[test]
fn a_body_that_ignores_the_variable_is_written_out_once() {
    for (looped, unrolled) in [
        ("for n in {1..135}; do sleep 20; done", "sleep 20"),
        (
            "for n in {1..135}; do if ! ps -p 4242 >/dev/null 2>&1; then break; fi; sleep 20; done",
            "if ! ps -p 4242 >/dev/null 2>&1; then break; fi; sleep 20",
        ),
    ] {
        assert_eq!(
            super::for_loop_unroll::unroll(looped).as_deref(),
            Some(unrolled),
            "{looped}"
        );
    }
}

#[test]
fn a_read_only_wait_loop_over_a_sequence_is_allowed() {
    for command in [
        "for n in {1..135}; do if ! ps -p 4242 >/dev/null 2>&1; then break; fi; sleep 20; done",
        "for n in {1..30}; do sleep 2; done; date '+%Y-%m-%d %H:%M:%S %z'",
        "for i in {1..5}; do echo \"pass $i\"; done",
    ] {
        let (action, reason) = decide(command);
        assert_ne!(action, "review", "{command}: {reason}");
        assert_ne!(action, "block", "{command}: {reason}");
    }
}

/// The loop proves nothing its body would not: a write in the body keeps its
/// own verdict however the header is written.
#[test]
fn a_sequence_keeps_the_body_verdict() {
    for command in [
        "for n in {1..3}; do rm -rf build$n; done",
        "for n in {1..135}; do rm -rf build; done",
        "for n in {1..3}; do cat .env; done",
    ] {
        assert_eq!(
            decide(command),
            decide(
                &command
                    .replacen("{1..3}", "1 2 3", 1)
                    .replacen("{1..135}", "1", 1)
            ),
            "{command}"
        );
        assert_ne!(decide(command).0, "allow", "{command}");
    }
}

/// A pass that changes shell state leaves the next pass somewhere else, so a
/// body holding `cd` is written out once per word, never once for the whole
/// header, and a header past the word bound keeps its review.
#[test]
fn a_body_that_carries_state_is_written_out_every_pass() {
    for (looped, unrolled) in [
        (
            "for n in {1..3}; do cd ..; ls; done",
            Some("cd ..; ls; cd ..; ls; cd ..; ls"),
        ),
        (
            "for n in a b; do export SEEN=1; ls; done",
            Some("export SEEN=1; ls; export SEEN=1; ls"),
        ),
        ("for n in {1..135}; do cd ..; ls; done", None),
        (
            "for n in {1..135}; do if ! ps -p 4242; then cd ..; fi; sleep 20; done",
            None,
        ),
        ("for n in {1..135}; do if cd ..; then ls; fi; done", None),
    ] {
        assert_eq!(
            super::for_loop_unroll::unroll(looped).as_deref(),
            unrolled,
            "{looped}"
        );
    }
}

#[test]
fn a_directory_change_that_compounds_keeps_the_written_out_verdict() {
    let looped = "cd src; for n in {1..5}; do cd ..; touch x; done";
    let written = "cd src; for n in 1 2 3 4 5; do cd ..; touch x; done";
    assert_eq!(decide(looped), decide(written), "{looped}");
    assert_ne!(decide(looped).0, "allow", "{looped}");
}

#[test]
fn other_brace_words_keep_their_review() {
    for looped in [
        // A referenced variable over more numbers than the word bound.
        "for n in {1..135}; do echo $n; done",
        // Padding, signs, letters, a zero step and glued text are not read.
        "for n in {01..10}; do echo $n; done",
        "for n in {-1..1}; do echo $n; done",
        "for n in {a..c}; do echo $n; done",
        "for n in {1..5..0}; do echo $n; done",
        "for n in {1..3}x; do echo $n; done",
        "for n in x{1..3}; do echo $n; done",
        "for n in {1..3; do echo $n; done",
        "for n in {1234567..1234568}; do echo $n; done",
    ] {
        assert_eq!(super::for_loop_unroll::unroll(looped), None, "{looped}");
    }
}

/// `$(seq 1 17)` names the same run of numbers as `{1..17}`, so a wait loop
/// over it is decided the same way.
#[test]
fn a_wait_loop_over_seq_is_allowed() {
    for command in [
        "for i in $(seq 1 17); do sleep 10; done; echo waited",
        "for i in $(seq 1 3); do echo $i; done",
        "for i in $(seq 5); do sleep 2; done",
    ] {
        let (action, reason) = decide(command);
        assert_eq!(action, "allow", "{command}: {reason}");
    }
}

/// Match the constant-body negative control in the native gate, where the
/// loop variable is unused and the unroller collapses repeated passes.
#[test]
fn a_seq_header_keeps_the_constant_delete_verdict() {
    let looped = "for n in $(seq 1 2); do rm README.md; done";
    let written = "for n in 1 2; do rm README.md; done";
    assert_eq!(decide(looped), decide(written), "{looped}");
    for command in [looped, written] {
        let (action, reason) = decide(command);
        assert_ne!(action, "allow", "{command}: {reason}");
    }
}

#[test]
fn a_seq_header_keeps_the_body_verdict() {
    for (looped, written) in [
        (
            "for n in $(seq 1 3); do rm -rf build$n; done",
            "for n in 1 2 3; do rm -rf build$n; done",
        ),
        (
            "for n in $(seq 3); do cat .env; done",
            "for n in 1 2 3; do cat .env; done",
        ),
    ] {
        assert_eq!(decide(looped), decide(written), "{looped}");
        assert_ne!(decide(looped).0, "allow", "{looped}");
    }
    for command in [
        "for n in $(seq 3 1); do sleep 1; done",
        "for n in $(seq 1 3; rm -rf x); do sleep 1; done",
        "for n in $(seq -w 1 3); do sleep 1; done",
    ] {
        assert_ne!(decide(command).0, "allow", "{command}");
    }
}

/// A comma brace in a loop word is the words the shell makes of it, so a loop
/// over `src/{one,two}.ts` reads each file as its spelled-out form would.
#[test]
fn a_comma_brace_header_unrolls_to_its_words() {
    for (looped, unrolled) in [
        (
            "for f in src/{one,two}.ts; do wc -l \"$f\"; done",
            "wc -l \"src/one.ts\"; wc -l \"src/two.ts\"",
        ),
        (
            "for f in {README,AGENTS}.md docs; do cat $f; done",
            "cat README.md; cat AGENTS.md; cat docs",
        ),
        ("for n in {1,2}; do echo $n; done", "echo 1; echo 2"),
        (
            "for f in {a,b}{c,d}; do cat $f; done",
            "cat ac; cat ad; cat bc; cat bd",
        ),
        // Commas outside every brace are literal text.
        (
            "for f in src/{one,two},,old.ts; do cat $f; done",
            "cat src/one,,old.ts; cat src/two,,old.ts",
        ),
    ] {
        assert_eq!(
            super::for_loop_unroll::unroll(looped).as_deref(),
            Some(unrolled),
            "{looped}"
        );
    }
    for kept in [
        "for f in src/{one,$x}.ts; do cat $f; done",
        "for f in \"src/{one,two}.ts\"; do cat $f; done",
        "for f in src/{one}.ts; do cat $f; done",
        "for f in {a,{b,c}}; do cat $f; done",
        "for f in src/{,one}.ts; do cat $f; done",
        "for f in src/{one,}.ts; do cat $f; done",
        "for f in src/{one,,two}.ts; do cat $f; done",
    ] {
        assert_ne!(
            super::for_loop_unroll::unroll(kept).as_deref(),
            Some("cat src/one.ts; cat src/two.ts"),
            "{kept}"
        );
    }
}

#[test]
fn a_read_loop_over_a_comma_brace_is_allowed_and_a_write_keeps_its_verdict() {
    let command = "for f in src/{one,report-window}.ts; do echo \"--- $f\"; wc -l \"$f\"; rg -n '^(export |const )' \"$f\"; done";
    let (action, reason) = decide(command);
    assert_ne!(action, "review", "{command}: {reason}");
    assert_ne!(action, "block", "{command}: {reason}");
    assert_eq!(
        decide("for f in {a,b}.env; do cat $f; done"),
        decide("cat a.env; cat b.env")
    );
}
