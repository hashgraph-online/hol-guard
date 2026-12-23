use super::{strictness_of, with_lookups, Read};

#[test]
fn a_lookup_reads_as_the_name_it_looks_up() {
    for (text, named) in [
        ("N=$(command -v node); $N a.mjs", "N=node; $N a.mjs"),
        ("$(which rm) -rf out", "rm -rf out"),
        ("\"$(which rm)\" -rf out", "\"rm\" -rf out"),
        ("`which node` a.mjs", "node a.mjs"),
        ("N=$(whence -p node)", "N=node"),
        ("N=$(type -P node)", "N=node"),
        ("N=$( command  -v node 2>/dev/null )", "N=node"),
        ("N=$(command -v node 2> /dev/null || true)", "N=node"),
        ("N=$(which g++-14)", "N=g++-14"),
        ("echo $HOME; $(which node) a", "echo $HOME; node a"),
    ] {
        assert_eq!(
            with_lookups(text, Read::First).as_deref(),
            Some(named),
            "{text}"
        );
    }
    assert_eq!(
        with_lookups("$(which x) rm out", Read::Absent).as_deref(),
        Some("env rm out")
    );
}

#[test]
fn anything_beside_the_lookup_keeps_its_own_reading() {
    for text in [
        "$(which node; rm -rf out)",
        "$(which node | head -1)",
        "$(which node || which nodejs || which deno)",
        "$(which node || cat name)",
        "$(which -a node)",
        "$(which $name)",
        "$(command node)",
        "$(cat node)",
        "$(which node > out)",
        "$(which $(cat name))",
        "$(which node",
        "\\$(which node)",
        "which node",
    ] {
        assert_eq!(with_lookups(text, Read::First), None, "{text}");
    }
    let many = "$(which a) ".repeat(super::MAX_LOOKUPS + 1);
    assert_eq!(with_lookups(&many, Read::First), None);
}

#[test]
fn a_fallback_and_a_quoted_lookup_have_their_own_readings() {
    let text = "P=$(which python3 || command -v python); $P a.py";
    for (read, wanted) in [
        (Read::First, "P=python3; $P a.py"),
        (Read::Fallback, "P=python; $P a.py"),
        (Read::Absent, "P=env; $P a.py"),
    ] {
        assert_eq!(with_lookups(text, read).as_deref(), Some(wanted));
    }
    assert_eq!(with_lookups(text, Read::Unquoted), None);
    assert_eq!(
        with_lookups("\"$(which node)\" a.mjs \"$x\"", Read::Unquoted).as_deref(),
        Some("$(which node) a.mjs \"$x\"")
    );
    // Quotes that hold more than the lookup stay.
    assert_eq!(with_lookups("\"$(which node) a\"", Read::Unquoted), None);
}

#[test]
fn the_stricter_of_two_programs_is_the_answer() {
    let general = "native_command_review_required";
    let ordered = [
        ("allow", "native_exact_safe_command"),
        ("sandbox-required", "native_workspace_containment_required"),
        ("review", general),
        ("review", "native_sensitive_file_access"),
        ("require-reapproval", general),
    ];
    for pair in ordered.windows(2) {
        let [weaker, stricter] = pair else { continue };
        assert!(
            strictness_of(weaker.0, weaker.1) < strictness_of(stricter.0, stricter.1),
            "{weaker:?} {stricter:?}"
        );
    }
}
