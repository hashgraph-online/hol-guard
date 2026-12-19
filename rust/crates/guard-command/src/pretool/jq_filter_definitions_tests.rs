use super::inline_definitions;

/// A definition after a pipe, or one with parameters, is inlined with each
/// argument in parentheses where the body uses its parameter.
#[test]
fn a_definition_with_parameters_or_after_a_pipe_is_inlined() {
    for (filter, expected) in [
        ("def f(x): x; f(.)", "(((.)))"),
        (".a | def f: .b; f", ".a | (.b)"),
        (
            ". as $all | def count(rows): {n: (rows | length)}; count($all)",
            ". as $all | ({n: ((($all)) | length)})",
        ),
        ("def pick(a; b): [a, b]; pick(.x; .y)", "([((.x)), ((.y))])"),
        (
            "def low: map(select(.p <= 10)); def st(rows): rows | low | length; st(.[])",
            "(((.[])) | (map(select(.p <= 10))) | length)",
        ),
    ] {
        assert_eq!(
            inline_definitions(filter).as_deref(),
            Some(expected),
            "{filter}"
        );
    }
}

/// A body sees the definitions written before it, so a parameter that
/// shares a name with a word inside one of them does not reach into it.
#[test]
fn a_parameter_does_not_reach_into_an_earlier_body() {
    assert_eq!(
        inline_definitions("def a: length; def f(length): a; f(env)").as_deref(),
        Some("((length))")
    );
    assert_eq!(
        inline_definitions("def f(x): x; def g(x): f(x | .a); g(.b)").as_deref(),
        Some("((((((.b)) | .a))))")
    );
}

#[test]
fn a_definition_outside_this_shape_is_refused() {
    for filter in [
        // A body with parameters binds no variable an argument could name.
        "def f(g): . as $x | g; . as $x | f($x)",
        "def f(g): $__loc__ | g; f(.)",
        // Arity: a parameter takes no arguments, and a call must match.
        "def f(x): x(1); f(.)",
        "def f(x): x; f(.; .)",
        "def f(x): x; f",
        "def f(x): x; f()",
        // Names that collide.
        "def f(x; x): x; f(.)",
        "def f(f): f; f(.)",
        "def a: .; def f(a): a; f(.)",
        "def f($x): $x; f(.)",
        // A definition must follow a pipe or start the filter.
        ".a, def f: .b; f",
        ".a + def f: .b; f",
        // Nested or unfinished.
        "def f(x): def g: x; g; f(.)",
        "def f(x): x;",
        "def f(x: x; f(.)",
        // Recursion.
        "def f(x): f(x); f(.)",
    ] {
        assert_eq!(inline_definitions(filter), None, "{filter}");
    }
}

/// Each definition that calls the one before twice doubles its expansion,
/// so a chain of them stops at the program bound.
#[test]
fn a_doubling_chain_with_parameters_is_refused() {
    let mut chain = String::from("def a0(x): x;");
    for index in 1..40 {
        let previous = index - 1;
        chain.push_str(&format!(
            " def a{index}(x): a{previous}(x) | a{previous}(x);"
        ));
    }
    chain.push_str(" a39(.)");
    assert_eq!(inline_definitions(&chain), None);
}

#[test]
fn a_chain_that_discards_its_doubled_arguments_is_refused() {
    // Each level hands the level before to a helper that drops it, so the
    // program stays tiny while the expansion work doubles at every level.
    for spelling in ["drop(a{p}) | drop(a{p})", "drop(a{p} | a{p})"] {
        let mut chain = String::from("def drop(x): .; def a0: .;");
        for index in 1..41 {
            let level = spelling.replace("{p}", &(index - 1).to_string());
            chain.push_str(&format!(" def a{index}: {level};"));
        }
        chain.push_str(" a40");
        let started = std::time::Instant::now();
        assert_eq!(inline_definitions(&chain), None, "{spelling}");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "{spelling}"
        );
    }
}

#[test]
fn a_comment_in_a_dropped_argument_is_refused() {
    // jq reads `#` to the line break as a comment, so the `"` after it opens
    // no string and the stage after the call runs. The argument the helper
    // drops must not take that stage out of the program the grammar checks.
    let safe_filter = super::super::super::safe_filter;
    assert!(safe_filter("def f(a): .; f(.) | .name"));
    for term in ["env", "$ENV", "input", "debug", "stderr"] {
        for filter in [
            format!("def f(a): .; f(. #\"\n) | {term} | .FOO #\")"),
            format!("def f(a): .; f(.) | .name #\n | {term}"),
        ] {
            assert!(!safe_filter(&filter), "{filter:?}");
        }
    }
    assert!(safe_filter("def f(a): .; f(\"#tag\") | .name"));
}
