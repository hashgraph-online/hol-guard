//! `hol-guard doctor` and its two passive reports.
//!
//! The bare form prints the diagnostics Guard already holds without starting a
//! harness's own executable. `--native` reports the native runtime alone:
//! whether it is available, whether a resident is already running, and this
//! process's counters. It returns before the rest of the scan and starts or
//! repairs nothing. `--harnesses` prints the static protection contract of
//! every supported harness and the approval gate's posture, read passively
//! from its state file.
//!
//! Each may carry one `--json`, read wherever it appears, as the launcher's
//! parser reads it. Everything else keeps the normal review path:
//! `doctor <harness>` runs that harness's executables to learn their
//! versions, `--repair` and `--fix` rewrite shims and queues, `--incident`
//! exports a report, and the root overrides point Guard at another home.

pub(super) fn doctor_inspection(words: &[&str]) -> bool {
    let Some((&"doctor", flags)) = words.split_first() else {
        return false;
    };
    let json_flags = flags.iter().filter(|word| **word == "--json").count();
    let rest: Vec<&str> = flags
        .iter()
        .copied()
        .filter(|word| *word != "--json")
        .collect();
    json_flags <= 1 && matches!(rest.as_slice(), [] | ["--native"] | ["--harnesses"])
}

#[cfg(test)]
mod tests {
    use super::super::safe_hol_guard_arguments;

    fn arguments(command: &str) -> Vec<String> {
        command.split_whitespace().map(str::to_owned).collect()
    }

    #[test]
    fn admits_the_passive_doctor_reports() {
        for command in [
            "doctor --native",
            "doctor --native --json",
            "doctor --json --native",
            "doctor --harnesses",
            "doctor --harnesses --json",
        ] {
            assert!(safe_hol_guard_arguments(&arguments(command)), "{command}");
        }
        for command in [
            "doctor --native --repair",
            "doctor --native --harnesses",
            "doctor --native --json --json",
            "doctor codex --native",
            "doctor --native --guard-home /tmp/other",
            "doctor --harnesses --home /tmp/other",
            "doctor --perf",
            "doctor reliability",
        ] {
            assert!(!safe_hol_guard_arguments(&arguments(command)), "{command}");
        }
    }
}
