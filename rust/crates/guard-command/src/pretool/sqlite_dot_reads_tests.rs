use super::describing_dot_command;

#[test]
fn schema_describing_dot_commands_are_reads() {
    for statement in [
        ".tables",
        ".tables item%",
        ".schema",
        ".schema items",
        ".schema main.items",
        ".schema --indent items",
        ".schema --nosys",
        ".indexes",
        ".indexes items",
        ".indices items",
        ".fullschema",
        ".fullschema --indent",
    ] {
        assert!(describing_dot_command(statement), "{statement}");
    }
}

#[test]
fn every_other_dot_command_and_spelling_stays_reviewed() {
    for statement in [
        "",
        ".",
        ".dump",
        ".output out.txt",
        ".once out.txt",
        ".shell rm -rf build",
        ".system id",
        ".read script.sql",
        ".load ./ext",
        ".import data.csv items",
        ".backup copy.db",
        ".save copy.db",
        ".cd /",
        ".tables items extra",
        ".schema items\n.shell id",
        ".schema items;.shell id",
        ".schema  items",
        ".schema items ",
        " .schema",
        ".schema 'items'",
        ".schema \"items\"",
        ".schema -items",
        ".schema items --indent",
        ".tables --indent",
        ".fullschema items",
        ".schematic",
        "tables",
        "select 1",
    ] {
        assert!(!describing_dot_command(statement), "{statement:?}");
    }
}
