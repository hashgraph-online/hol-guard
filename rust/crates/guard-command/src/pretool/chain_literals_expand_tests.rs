use super::super::substitute;

#[test]
fn trims_and_arithmetic_of_a_bound_literal_are_written_out() {
    for (command, expected) in [
        (
            "t=api:v2; id=${t%%:*}; echo \"$id\"",
            "t=api:v2; id=api; echo \"api\"",
        ),
        ("t=a.b.c; echo ${t%.*} ${t%%.*}", "t=a.b.c; echo a.b a"),
        ("t=a.b.c; echo ${t#*.} ${t##*.}", "t=a.b.c; echo b.c c"),
        ("t=ab; echo ${t%?}", "t=ab; echo a"),
        ("a=foo; b=${a}bar; echo $b", "a=foo; b=foobar; echo foobar"),
        ("x=1; y=$((x+1)); echo $y", "x=1; y=2; echo 2"),
        (
            "L=5; sed -n \"${L},$((L + 3))p\" README.md",
            "L=5; sed -n \"5,8p\" README.md",
        ),
        ("L=4; echo $((L*2+3-1))", "L=4; echo 10"),
    ] {
        assert_eq!(substitute(command).as_deref(), Some(expected), "{command}");
    }
}

#[test]
fn forms_the_literal_cannot_settle_are_left_as_written() {
    for command in [
        // Negative, octal, division and unbound operands.
        "x=1; echo $((x-2))",
        "x=08; echo $((x+1))",
        "x=4; echo $((x/2))",
        "echo $((y+1))",
        // Brackets, unbound names and a result that is no longer a literal.
        "t=ab; echo ${t%[b]}",
        "echo ${HOME%%/*}",
        "t=a; echo ${t%a}",
    ] {
        let substituted = substitute(command);
        assert!(
            substituted.as_deref().is_none_or(|text| text.contains('$')),
            "{command} => {substituted:?}"
        );
    }
}

#[test]
fn other_brace_and_arithmetic_shapes_stay_refused() {
    for command in [
        "t=a; echo ${t:-x}",
        "t=a; echo ${t^^}",
        "t=a; echo ${t%%$(id)}",
        "x=1; echo $(( x << 2 ))",
        "x=1; echo $((x)) $(id)",
    ] {
        let substituted = substitute(command);
        assert!(
            substituted.as_deref().is_none_or(|text| text.contains('$')),
            "{command} => {substituted:?}"
        );
    }
}

#[test]
fn a_wildcard_heavy_trim_of_a_long_value_settles_quickly() {
    let value = "a".repeat(256);
    let pattern = "*a".repeat(40) + "b";
    let command = format!("t={value}; echo ${{t%%{pattern}}} ${{t#*a*a}}");
    let started = std::time::Instant::now();
    let substituted = substitute(&command);
    assert!(started.elapsed() < std::time::Duration::from_secs(1));
    let expected = format!("t={value}; echo {value} {}", "a".repeat(254));
    assert_eq!(substituted.as_deref(), Some(expected.as_str()));
}

#[test]
fn a_trim_pattern_past_the_length_bound_is_left_as_written() {
    let pattern = "*a".repeat(70);
    let command = format!("t=aaa; echo ${{t%%{pattern}}}");
    let substituted = substitute(&command);
    assert!(
        substituted.as_deref().is_none_or(|text| text.contains('$')),
        "{substituted:?}"
    );
}

#[test]
fn a_command_substitution_is_never_read_as_a_trim() {
    let shape = |text: &str| super::shape_end(&text.chars().collect::<Vec<_>>(), 0);
    assert_eq!(shape("${x%a}"), Some(6));
    assert_eq!(shape("$((x+1))"), Some(8));
    for text in ["$(x%a}", "$(x%%a} ; id)", "$[x%a}", "$x%a}"] {
        assert_eq!(shape(text), None, "{text}");
    }
    for command in ["t=ab; echo $(t%a}x)", "t=ab; echo \"$(t%a} ; id)\""] {
        let substituted = substitute(command);
        assert!(
            substituted
                .as_deref()
                .is_none_or(|text| text.contains("$(")),
            "{command} => {substituted:?}"
        );
    }
}

#[test]
fn replacements_in_a_bound_literal_are_written_out() {
    for (command, expected) in [
        (
            "f=docs/guide.md; cat ${f//guide/notes}",
            "f=docs/guide.md; cat docs/notes.md",
        ),
        ("f=a-b-c; echo ${f/-/_}", "f=a-b-c; echo a_b-c"),
        ("f=a-b-c; echo ${f//-/_}", "f=a-b-c; echo a_b_c"),
        (
            "b=feature/x/y; echo ${b//\\//-}",
            "b=feature/x/y; echo feature-x-y",
        ),
        ("v=v1.2.3; echo ${v/#v/}", "v=v1.2.3; echo 1.2.3"),
        (
            "f=notes.md; echo ${f/%.md/.txt}",
            "f=notes.md; echo notes.txt",
        ),
        ("f=a.tar.gz; echo ${f/.*/}", "f=a.tar.gz; echo a"),
        (
            "f=src/a.rs; echo ${f//?.rs/x.rs}",
            "f=src/a.rs; echo src/x.rs",
        ),
        ("f=abc; echo ${f/x/y}", "f=abc; echo abc"),
    ] {
        assert_eq!(substitute(command).as_deref(), Some(expected), "{command}");
    }
}

#[test]
fn replacements_the_literal_cannot_settle_are_left_as_written() {
    for command in [
        // A replacement that runs, reads or rebuilds something.
        "f=ab; echo ${f/a/$(id)}",
        "f=ab; echo ${f/a/`id`}",
        "f=ab; echo ${f/a/$HOME}",
        "f=ab; echo ${f/a/&&}",
        "f=ab; echo ${f/a/\"x\"}",
        "f=ab; echo ${f/a/~}",
        // A pattern the shell reads beyond `*`, `?` and `\/`.
        "f=ab; echo ${f/[a]/x}",
        "f=ab; echo ${f/\\a/x}",
        "f=ab; echo ${f/$(id)/x}",
        // A pattern that could match nothing, and a name with no value.
        "f=ab; echo ${f//*/x}",
        "f=ab; echo ${f/#/x}",
        "echo ${g//a/b}",
        // A result the shell would split or empty.
        "f=ab; echo ${f//ab/}",
        "f=ab; echo ${f/a/x y}",
    ] {
        let substituted = substitute(command);
        assert!(
            substituted
                .as_deref()
                .is_none_or(|text| text.contains("${")),
            "{command} => {substituted:?}"
        );
    }
}

#[test]
fn case_mode_dependent_replacements_remain_unresolved() {
    for command in [
        "f=NOTES.txt; echo ${f/notes.txt/other.txt}",
        "f=AAaa; echo ${f/a/x}",
        "f=readme.MD; echo ${f/%.md/.txt}",
        "f=ABC; echo ${f/#a*/x}",
        "f=AaA; echo ${f//a/x}",
        "f=xAb; echo ${f/?a?/x}",
    ] {
        let substituted = substitute(command);
        assert!(
            substituted
                .as_deref()
                .is_none_or(|text| text.contains("${")),
            "{command}: {substituted:?}"
        );
    }
    for (command, expected) in [
        (
            "f=README.md; echo ${f/%.md/.txt}",
            "f=README.md; echo README.txt",
        ),
        ("f=Aa; echo ${f//?/-}", "f=Aa; echo --"),
        ("f=Ab; echo ${f/x/y}", "f=Ab; echo Ab"),
    ] {
        assert_eq!(substitute(command).as_deref(), Some(expected), "{command}");
    }
}

#[test]
fn replacement_output_growth_is_bounded() {
    let value = "a".repeat(256);
    let expansion = format!("f={value}; echo ${{f//a/aa}}");
    let substituted = substitute(&expansion);
    assert!(
        substituted
            .as_deref()
            .is_none_or(|text| text.contains("${")),
        "{substituted:?}"
    );
}

#[test]
fn many_replacements_exhaust_one_projection_budget() {
    // Individually affordable exact-span matches; together they use more
    // than the projection budget. A partially rewritten command is not used.
    let value = "a".repeat(128);
    let pattern = "b".repeat(64);
    let operand = format!("${{f/{pattern}/x}}");
    let command = format!("f={value}; echo {}", vec![operand; 24].join(" "));
    assert!(command.len() < 8192);
    assert!(substitute(&command).is_none());
}
