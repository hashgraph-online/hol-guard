use super::super::extract_command_substitution_spans;

fn bodies(command: &str) -> Vec<String> {
    extract_command_substitution_spans(command)
        .into_iter()
        .map(|span| span.body)
        .collect()
}

#[test]
fn arithmetic_over_a_substitution_reads_the_inner_command() {
    assert_eq!(
        bodies("PP=$(( $(ps -o ppid= -p 42) ))"),
        ["ps -o ppid= -p 42"]
    );
    assert_eq!(bodies("echo $(( $(date +%s) - start ))"), ["date +%s"]);
    assert_eq!(
        bodies("echo $(( $(wc -l < a) + $(wc -l < b) ))"),
        ["wc -l < a", "wc -l < b"]
    );
    assert_eq!(
        bodies("echo $(( ($(git rev-list --count HEAD) - 1) * 2 ))"),
        ["git rev-list --count HEAD"]
    );
    assert_eq!(bodies(r#"echo "jobs=$(( $(nproc) / 2 ))""#), ["nproc"]);
    assert_eq!(bodies(r#"n="$(( $(nproc) ))"; echo "$n""#), ["nproc"]);
}

#[test]
fn an_arithmetic_assigned_in_front_of_a_program_keeps_the_old_reading() {
    for command in [
        "X=$(( $(date +%s) )) gh pr merge 17",
        r#"X="$(( $(date +%s) ))" gh pr merge 17"#,
        r#"X="$(( $(date +%s) ))"x gh pr merge 17"#,
    ] {
        let found = bodies(command);
        assert!(
            found.iter().all(|body| body.starts_with('(')),
            "{command}: {found:?}"
        );
    }
}

#[test]
fn a_subshell_list_keeps_the_old_reading() {
    for command in [
        "echo $((cd a); (ls b))",
        "echo $(( $(ls); rm x ))",
        "echo $(( $(ls) + 'a' ))",
        "echo $(( $(ls) + `id` ))",
        "echo $(( $((1)) + $(ls) ))",
        "echo $(( $(ls) + 1",
    ] {
        let found = bodies(command);
        assert!(
            found.iter().all(|body| body.starts_with('(')),
            "{command}: {found:?}"
        );
    }
    assert_eq!(bodies("echo $((1 + 2))"), ["(1 + 2)"]);
}
