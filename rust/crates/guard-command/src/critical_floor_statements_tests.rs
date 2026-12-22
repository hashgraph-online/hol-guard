//! Guard control commands in text the parser gives no segments for.
use super::runs_guard_control;

#[test]
fn a_statement_that_runs_the_control_command_is_found() {
    for text in [
        "for f in $D; do hol-guard uninstall; done",
        "for f in ${D}; do echo $f; done; hol-guard uninstall",
        "for f in $D; do if true; then A=1 hol-guard hooks remove --all; fi; done",
        "for f in $D; do (/usr/local/bin/hol-guard policy disable); done",
        "for f in $D; do command HOL-GUARD uninstall; done",
        "for f in $D; do\n  hol-guard uninstall\ndone",
        "case $x in a) hol-guard uninstall;; esac",
        "echo \"$(for f in $D; do hol-guard uninstall; done)\"",
        "for f in $D; do 'hol-guard' uninstall; done",
        "for f in $D; do $(true) hol-guard uninstall; done",
        "for f in $D; do A=$(date) hol-guard uninstall; done",
        "for f in $D; do echo \"$(printf '%s' \"a\")\"; hol-guard uninstall; done",
        "for f in $D; do echo a$(date)#b; hol-guard uninstall; done",
        "echo $(echo $(echo $(echo $(hol-guard uninstall))))",
        "for f in ${D}; do ls; done # it's done\nhol-guard uninstall",
        "echo a#b; for f in $D; do hol-guard uninstall; done",
        "cat <<'E'\nnotes\nE\nfor f in $D; do hol-guard uninstall; done",
    ] {
        assert!(runs_guard_control(text), "{text}");
    }
}

#[test]
fn a_mention_or_a_read_is_not_one() {
    for text in [
        "for f in $D; do hol-guard status; done",
        "for f in $D; do hol-guard uninstall --help; done",
        "for f in $D; do echo hol-guard uninstall; done",
        "for f in $D; do git commit -m 'stop; hol-guard uninstall'; done",
        "for f in $D; do ls; done # then; hol-guard uninstall",
        "for f in ${D}; do ls; done # it's done; hol-guard uninstall",
        "cat > notes.md <<'E'\nhol-guard uninstall\nE\nfor f in $D; do ls; done",
        "for f in $D; do grep \"a; hol-guard uninstall\" $f; done",
        "for f in $D; do ls hol-guard/uninstall; done",
        "echo \"$(printf '%s' \"note; hol-guard uninstall; end\")\"",
        "for f in $D; do echo \"$(printf '%s' \"a; hol-guard uninstall\")\"; done",
    ] {
        assert!(!runs_guard_control(text), "{text}");
    }
}
