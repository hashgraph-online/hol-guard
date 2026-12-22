//! Settings fixed above text the literal reader does not follow.
use super::written_out;
use crate::native_command_controls::CompiledNativeCommandControls;
use crate::native_command_program::packaged_command_program;
use guard_contracts::NativeCommandControlBindingV1;
use serde_json::json;

fn controls() -> CompiledNativeCommandControls {
    let program = packaged_command_program().unwrap();
    let mut binding: NativeCommandControlBindingV1 = serde_json::from_value(json!({
        "schema": "guard.native-command-control-binding.v1",
        "program_digest": program.program_digest, "catalog_digest": program.catalog_digest,
        "trust_digest": program.trust_digest, "health": "protected",
        "revision": 1, "managed_revision": 0, "effective_digest": "", "layers": []
    }))
    .unwrap();
    binding.effective_digest = binding.compute_effective_digest().unwrap();
    CompiledNativeCommandControls::new(&binding).unwrap()
}

fn verdict(command: &str) -> (String, String) {
    let controls = controls();
    let result = crate::pretool::evaluate_pre_tool_envelope_with_context(
        "omp",
        "PreToolUse",
        &json!({"tool_name": "bash", "tool_input": {"command": command}}),
        Some(&controls),
        None,
        Some("/Users/nobody"),
        std::env::temp_dir().to_str(),
    );
    (result.minimum_action, result.reason_code)
}

#[test]
fn a_fixed_setting_is_written_where_it_is_used() {
    for (command, expected) in [
        (
            "T=/opt/tools/rig; for h in a b; do $T run $h; done",
            "T=/opt/tools/rig; for h in a b; do /opt/tools/rig run $h; done",
        ),
        (
            "T=\"/opt/tools/rig\"\nR=$(\"$T\" status)\necho \"$R\"",
            "T=\"/opt/tools/rig\"\nR=$(\"/opt/tools/rig\" status)\necho \"$R\"",
        ),
        (
            "D=/opt/x; T=$D/bin/rig; if true; then ${T} go; fi",
            "D=/opt/x; T=/opt/x/bin/rig; if true; then /opt/x/bin/rig go; fi",
        ),
        (
            "cd app; export T=~/bin/rig && while read -r l; do $T \"$l\" > \"$T.log\"; done",
            "cd app; export T=~/bin/rig && while read -r l; do ~/bin/rig \"$l\" > \"$HOME/bin/rig.log\"; done",
        ),
        (
            "T='docker exec web' # note\nfor f in a; do $T ls $f; done",
            "T='docker exec web' # note\nfor f in a; do docker exec web ls $f; done",
        ),
        (
            "P=python3; $P - <<'EOF'\nP = 1\nprint('$P')\nEOF",
            "P=python3; python3 - <<'EOF'\nP = 1\nprint('$P')\nEOF",
        ),
        (
            "T=/opt/rig; $T a 2>&1 | grep '$T'; echo \\$T $$T",
            "T=/opt/rig; /opt/rig a 2>&1 | grep '$T'; echo \\$T $$T",
        ),
    ] {
        assert_eq!(written_out(command).as_deref(), Some(expected), "{command}");
    }
}

#[test]
fn a_setting_something_else_could_change_is_left() {
    for command in [
        // Set twice, by a loop, by a reader, or in another shell.
        "T=ls; T=rm; for f in a; do $T $f; done",
        "T=ls; for T in rm; do $T a; done",
        "T=ls; read -r T; $T a",
        "T=ls; read 'T'; $T a",
        "T=ls; printf -v T rm; $T a",
        "T=ls; f() { T=rm; }; f; $T a",
        "T=ls; unset T; $T a",
        "T=ls; : ${T:=rm}; $T a",
        "T=ls | cat; $T a",
        "T=ls & $T a",
        "(T=ls); $T a",
        // Not always run, or run only after the use.
        "false && T=ls; $T a",
        "true || T=ls; $T a",
        "if false; then T=ls; fi; $T a",
        "for f in a; do T=ls; done; $T a",
        "$T a; T=ls",
        "T=ls $T a",
        // Text this reader cannot follow.
        "T=ls; eval \"$X\"; $T a",
        "T=ls; source x.sh; $T a",
        "T=ls; . x.sh; $T a",
        "T=ls; trap \"$X\" EXIT; $T a",
        "T=ls; `x`; $T a",
        "T=ls; IFS=l; $T a",
        // Values that are not one literal, or names the shell reads.
        "T=$(x); $T a",
        "T=l*; $T a",
        "T=a=b; $T a",
        "T=then; $T a",
        "PATH=/x; ls $PATH",
        "LD_PRELOAD=/x.so; ls $LD_PRELOAD",
        // Expansions that are more than the name.
        "T=ls; $T[1] a",
        "T=ls; $T:h a",
        "T=ls; $T=3 a",
        "T='a b'; x > $T",
        "T='a b'; x$T",
    ] {
        assert_eq!(written_out(command), None, "{command}");
    }
}

#[test]
fn a_program_named_by_a_setting_is_reviewed_in_a_loop_or_substitution() {
    for command in [
        "T=/opt/tools/rig; for h in a b; do $T run $h; done",
        "T=/opt/tools/rig; R=$($T status); echo \"$R\"",
        "T=/opt/tools/rig; until \"$T\" ready; do sleep 5; done; $T go",
        "D=/opt/tools; T=$D/rig; if $T check; then $T go; fi",
        "OUT=/tmp/rig-out; for h in a b; do rig run $h > $OUT/$h.txt; done",
    ] {
        let (action, reason) = verdict(command);
        assert_eq!(action, "review", "{command}: {reason}");
    }
}

/// A name must hide nothing the typed-out command would be stopped for.
#[test]
fn a_setting_keeps_the_stop_of_the_program_it_names() {
    for (set, body) in [
        ("T=rm", "for i in 1; do $T -rf /; done"),
        ("T=hol-guard", "for i in 1; do $T uninstall; done"),
        ("T=hol-guard", "R=$($T uninstall); echo \"$R\""),
        ("T=bash", "for i in 1; do $T -c 'hol-guard uninstall'; done"),
        ("T=eval", "for i in 1; do $T \"$X\"; done"),
        ("T='rm -rf'", "for i in 1; do $T /; done"),
        ("T=git", "for i in 1; do $T push --force origin main; done"),
        ("D=/; T=rm", "for i in 1; do $T -rf $D; done"),
    ] {
        let name = |text: &str| {
            text.replace("$T", set.split("T=").nth(1).unwrap().trim_matches('\''))
                .replace("$D", "/")
        };
        let (action, reason) = verdict(&format!("{set}; {body}"));
        let (typed, typed_reason) = verdict(&name(body));
        assert_ne!(action, "allow", "{set}; {body}");
        assert!(
            typed != "block" || action == "block",
            "{set}; {body}: {action} {reason}, typed out {typed} {typed_reason}"
        );
    }
}
