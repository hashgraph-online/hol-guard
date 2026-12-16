use super::{help_request, HELP_ONLY_WHEN_FIRST, HELP_SUBCOMMANDS};

fn asks_for_help(command: &str) -> bool {
    help_request(&command.split_whitespace().collect::<Vec<_>>())
}

#[test]
fn every_subcommand_prints_its_help_without_a_review() {
    for command in [
        "sandbox --help",
        "sandbox -h",
        "sandbox entry --help",
        "sandbox entry on --help",
        "help sandbox",
        "guard sandbox --help",
        "browser --help",
        "browser sites --help",
        "browser sites list -h",
        "integrations --help",
        "integrations connect --help",
        "metrics --help",
        "plugin --help",
        "plugin updates --help",
        "telemetry --help",
        "telemetry plugins on --help",
        "undo --help",
        "undo restore --help",
        "ctx --help",
    ] {
        assert!(asks_for_help(command), "{command}");
    }
}

#[test]
fn a_subcommand_that_runs_its_words_prints_help_only_when_asked_first() {
    for subcommand in HELP_ONLY_WHEN_FIRST {
        assert!(
            !HELP_SUBCOMMANDS.contains(subcommand),
            "{subcommand} would run the word in `hol-guard {subcommand} <word> --help`"
        );
        for command in ["--help", "-h"] {
            assert!(asks_for_help(&format!("{subcommand} {command}")));
        }
        assert!(asks_for_help(&format!("help {subcommand}")));
        for words in [
            "npm --help",
            "npm install --help",
            "-- --help",
            "--dry-run --help",
            "npm",
            "",
        ] {
            let command = format!("{subcommand} {words}");
            assert!(!asks_for_help(&command), "{command}");
        }
        assert!(!asks_for_help(&format!("help {subcommand} npm")));
    }
}

#[test]
fn an_action_without_a_help_flag_is_not_a_help_request() {
    for command in [
        "sandbox entry on --harness codex",
        "sandbox entry on",
        "browser sites forget example.test",
        "integrations disconnect",
        "integrations connect ../provider --help",
        "undo restore --path notes.md",
        "undo restore --path --help",
        "plugin install example",
        "telemetry plugins on",
    ] {
        assert!(!asks_for_help(command), "{command}");
    }
}
