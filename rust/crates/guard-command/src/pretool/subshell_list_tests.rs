use super::{split, Element};

#[test]
fn a_list_of_groups_and_tests_splits_into_its_elements() {
    assert_eq!(
        split("(cd web && echo web); (cd api && echo api)"),
        Some(vec![
            Element::Group("cd web && echo web".to_owned()),
            Element::Group("cd api && echo api".to_owned()),
        ])
    );
    assert_eq!(
        split("[ -d web ] && (cd web && ls); test -d api && (cd api && ls);"),
        Some(vec![
            Element::Test("[ -d web ]".to_owned()),
            Element::Group("cd web && ls".to_owned()),
            Element::Test("test -d api".to_owned()),
            Element::Group("cd api && ls".to_owned()),
        ])
    );
    assert_eq!(
        split("(cd web && echo \"== web\")\n(cd api && ls) || (echo none)"),
        Some(vec![
            Element::Group("cd web && echo \"== web\"".to_owned()),
            Element::Group("cd api && ls".to_owned()),
            Element::Group("echo none".to_owned()),
        ])
    );
}

#[test]
fn an_element_that_can_change_the_shell_keeps_the_list_whole() {
    for command in [
        // A bare `cd` moves every later element.
        "cd web; (cd api && ls)",
        "(cd web && ls); cd api; (ls)",
        "export X=1; (env)",
        // Only one element, or no group at all.
        "(cd web && ls)",
        "[ -d web ] && [ -d api ]",
        // Pipes, backgrounding and redirections join or move output.
        "(cd web && ls) | sh",
        "(cd web && ls) & (cd api && ls)",
        "(cd web && ls) > out.txt; (ls)",
        // Nested groups and expansions are not read here.
        "(cd web && (cd api && ls)); (ls)",
        "(cd $(cat dir) && ls); (ls)",
        "(cd \"$(cat dir)\" && ls); (ls)",
        "(cd `cat dir` && ls); (ls)",
        "[ -d $HOME ] && (ls); (ls)",
        "! (ls); (ls)",
        "(ls); (cat <<EOF\nx\nEOF\n)",
        "(ls) && ",
        "(); (ls)",
    ] {
        assert_eq!(split(command), None, "{command}");
    }
}

#[test]
fn an_if_clause_reads_as_its_test_and_its_group() {
    assert_eq!(
        split("if [ -d web ]; then (cd web && ls); fi; if [ -d api ]; then (cd api && ls); fi"),
        Some(vec![
            Element::Test("[ -d web ]".to_owned()),
            Element::Group("cd web && ls".to_owned()),
            Element::Test("[ -d api ]".to_owned()),
            Element::Group("cd api && ls".to_owned()),
        ])
    );
    for command in [
        "if [ -d web ]; then cd web && ls; fi",
        "if [ -d web ]; then (cd web && ls); else (ls); fi",
        "if [ -d web ]; then (cd web && ls); (ls); fi",
        "if [ -d web ]; then (cd web && ls); fix",
        "if cd web; then (ls); fi",
        "iff [ -d web ]; then (ls); fi",
    ] {
        assert_eq!(split(command), None, "{command}");
    }
}

#[test]
fn a_loop_over_an_if_guarded_subshell_unrolls_to_if_clauses() {
    // `then` opens a list, so the `(` after it opens a subshell.
    assert_eq!(
        super::super::for_loop_unroll::unroll(
            "for d in web api; do if [ -d $d ]; then (cd $d && ls); fi; done"
        )
        .as_deref(),
        Some("if [ -d web ]; then (cd web && ls); fi; if [ -d api ]; then (cd api && ls); fi")
    );
}
