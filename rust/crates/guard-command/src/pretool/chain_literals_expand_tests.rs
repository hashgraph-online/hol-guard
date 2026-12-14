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
        "t=a; echo ${t/a/b}",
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
