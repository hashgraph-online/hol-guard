//! Shapes [`super::controls_inspection`] admits and refuses, read through the
//! launcher's whole argument check so no other arm admits them instead.

fn admitted(command: &str) -> bool {
    let words: Vec<String> = command.split_whitespace().map(str::to_owned).collect();
    super::super::safe_hol_guard_arguments(&words)
}

/// `command controls` reads print what Guard already holds; every verb that
/// changes a control, writes a bundle or overrides a root stays reviewed.
#[test]
fn command_controls_reads_are_admitted_and_changes_are_not() {
    for allowed in [
        "command controls status",
        "command controls list --json",
        "command controls show command.kubernetes-secrets",
        "command controls patterns",
        "command controls patterns kubernetes --json",
        "command controls patterns --tool command.kubernetes-secrets --json",
        "command controls patterns port-forward --tool command.kubernetes",
        "command controls patterns --tool command.kubernetes port-forward",
    ] {
        assert!(admitted(allowed), "{allowed}");
    }
    for refused in [
        "command controls",
        "command controls patterns .env",
        "command controls patterns $QUERY",
        "command controls patterns ${QUERY}",
        "command controls patterns `q`",
        "command controls patterns \\.env --json",
        "command controls patterns secrets*",
        "command controls patterns .env --tool command.git",
        "command controls set command.git.push allow",
        "command controls enable command.git",
        "command controls disable command.git",
        "command controls recover-authority",
        "command controls acknowledge-degraded",
        "command controls enroll --actor local-admin",
        "command controls export-offline /tmp/bundle.json",
        "command controls import-offline /tmp/bundle.json",
        "command controls show ../escape",
        "command controls show -x",
        "command controls show a b",
        "command controls patterns -x",
        "command controls patterns --tool",
        "command controls patterns --tool ../x",
        "command controls patterns a b",
        "command controls patterns a --tool x extra",
        "command controls status --json --json",
        "command controls status --home /tmp/other",
        "command controls patterns --guard-home /tmp/other",
        "command controls list --workspace /tmp/other",
    ] {
        assert!(!admitted(refused), "{refused}");
    }
}
