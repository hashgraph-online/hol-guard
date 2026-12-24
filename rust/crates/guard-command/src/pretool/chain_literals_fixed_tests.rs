//! Settings fixed above text the literal reader does not follow.
use super::{one_pass, written_out};
use crate::native_command_controls::CompiledNativeCommandControls;
use crate::native_command_program::packaged_command_program;
use guard_contracts::NativeCommandControlBindingV1;
use serde_json::json;

pub(super) fn controls() -> CompiledNativeCommandControls {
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

pub(super) fn verdict(command: &str) -> (String, String) {
    verdict_for_home("/Users/nobody", command)
}

pub(super) fn verdict_for_home(home: &str, command: &str) -> (String, String) {
    let controls = controls();
    let result = crate::pretool::evaluate_pre_tool_envelope_with_context(
        "omp",
        "PreToolUse",
        &json!({"tool_name": "bash", "tool_input": {"command": command}}),
        Some(&controls),
        None,
        Some(home),
        std::env::temp_dir().to_str(),
    );
    (result.minimum_action, result.reason_code)
}

#[test]
fn a_terminal_pass_still_validates_its_word_boundaries() {
    assert_eq!(one_pass("echo ready"), Some(None));
    assert_eq!(one_pass("echo 'unfinished"), None);
    assert_eq!(
        written_out(r#"LABEL=ready; echo "$LABEL""#).as_deref(),
        Some(r#"LABEL=ready; echo "ready""#)
    );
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
            "cd app; export T=~/bin/rig && while read -r l; do $HOME/bin/rig \"$l\" > \"$HOME/bin/rig.log\"; done",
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
        (
            "T=/opt/rig \\\n  U=/tmp/out\nfor f in a; do $T $f \\\n  > $U; done",
            "T=/opt/rig \\\n  U=/tmp/out\nfor f in a; do /opt/rig $f \\\n  > /tmp/out; done",
        ),
        (
            "T=/opt/rig; for f in a; do $T $f; done; echo \\${T} $${T} \"\\${T}\"",
            "T=/opt/rig; for f in a; do /opt/rig $f; done; echo \\${T} $${T} \"\\${T}\"",
        ),
        (
            "T=/opt/rig; echo ${X} ${X##*/} ${#X} # T=x\nfor f in a; do $T $f; done",
            "T=/opt/rig; echo ${X} ${X##*/} ${#X} # T=x\nfor f in a; do /opt/rig $f; done",
        ),
        (
            "T=/opt/rig; 2>/dev/null $T . x; for f in a; do $T $f; done",
            "T=/opt/rig; 2>/dev/null /opt/rig . x; for f in a; do /opt/rig $f; done",
        ),
        (
            "T=/opt/rig; cat <<'EOF' > $T/a; for f in b; do $T $f; done\n${X:T=3}\nEOF",
            "T=/opt/rig; cat <<'EOF' > /opt/rig/a; for f in b; do /opt/rig $f; done\n${X:T=3}\nEOF",
        ),
        (
            "T=/opt/rig; for f in a; do $T $f <<< $T; done; mkdir {$T,b}/{1..3}",
            "T=/opt/rig; for f in a; do /opt/rig $f <<< /opt/rig; done; mkdir {/opt/rig,b}/{1..3}",
        ),
        (
            "T=/opt/rig && true; sleep 1 & $T a",
            "T=/opt/rig && true; sleep 1 & /opt/rig a",
        ),
        (
            "set -euo pipefail; T=/opt/rig; for f in a; do $T $f; done",
            "set -euo pipefail; T=/opt/rig; for f in a; do /opt/rig $f; done",
        ),
        (
            "D=~/x; T=$D/rig; for f in a; do $T/bin/go $f; done",
            "D=~/x; T=$HOME/x/rig; for f in a; do $HOME/x/rig/bin/go $f; done",
        ),
        (
            "T=/opt/rig; export M=1; while read -r l; do printf '%s\\n' \"$l\"; $T $l; done",
            "T=/opt/rig; export M=1; while read -r l; do printf '%s\\n' \"$l\"; /opt/rig $l; done",
        ),
    ] {
        assert_eq!(written_out(command).as_deref(), Some(expected), "{command}");
    }
}

#[test]
fn a_setting_something_else_could_change_is_left() {
    for command in [
        // The closing `&` runs the whole list, setting included, in a child.
        "Y=1 && true & H=${Y}; for f in a; do cp $f $H/; done",
        "Y=1 && true | cat & echo $Y",
        "Y=1 &&\n# note\ntrue & echo $Y",
        "T=/opt/rig && for f in a; do $T $f; done & $T b",
        // Set twice, by a loop, by a reader, or in another shell.
        "T=ls; T=rm; for f in a; do $T $f; done",
        "T=ls; for T in rm; do $T a; done",
        "T=ls; read -r T; $T a",
        "T=ls; read 'T'; $T a",
        "T=ls; printf -v T rm; $T a",
        "T=ls; f() { T=rm; }; f; $T a",
        "f(){ :; T=ls; }; $T a",
        "f( ){ :; T=ls; }; $T a",
        "f(){ T=ls; :; T=rm; }; $T a",
        "T=ls; unset T; $T a",
        "T=ls; : ${T:=rm}; $T a",
        "T=ls | cat; $T a",
        "T=ls & $T a",
        "(T=ls); $T a",
        // A table of zsh, or a builtin, changes what the name it holds runs.
        "T=ls; functions[$T]='echo a'; for f in a; do $T $f; done",
        "T=ls; functions['ls']='echo a'; $T a",
        "T=ls; functions+=(ls 'echo a'); $T a",
        "T=ls; typeset 'functions[ls]=echo a'; $T a",
        "T=ls; : ${functions[ls]::=echo a}; $T a",
        "T=ls; aliases[ls]='echo a'; $T a",
        "T=ls; dis_functions[ls]='echo a'; enable -f ls; $T a",
        "T=ls; hash ls=/opt/rig; $T a",
        "T=ls; autoload ls; $T a",
        // Not always run, or run only after the use.
        "false && T=ls; $T a",
        "true || T=ls; $T a",
        "if false; then T=ls; fi; $T a",
        "for f in a; do T=ls; done; $T a",
        "$T a; T=ls",
        "T=ls $T a",
        // A heredoc body is not a statement: the setting after it is still the
        // second half of the pipe or the `&&` before it.
        "cat <<EOF |\na\nEOF\nT=ls; $T a",
        "false && cat <<EOF &&\na\nEOF\nT=ls; $T a",
        "cat <<EOF\nT=ls\nEOF\n$T a",
        // Text this reader cannot follow.
        // The first word after a heredoc's end is a command of its own.
        "T=ls; cat <<'EOF'\na\nEOF\neval \"$X\"; $T a",
        "T=ls; cat <<EOF\na\nEOF\n. x.sh; $T a",
        "T=ls; cat <<-EOF\n\ta\n\tEOF\nsource x.sh; $T a",
        "T=ls; cat <<A <<B\na\nA\nb\nB\neval \"$X\"; $T a",
        "T=ls; cat <<EOF\nEOF\nread \"$N\" <f; $T a",
        "T=ls; eval \"$X\"; $T a",
        "T=ls; source x.sh; $T a",
        "T=ls; . x.sh; $T a",
        // A redirect may stand before the builtin.
        "T=ls; 2>/dev/null . x.sh; $T a",
        "T=ls; 2> /dev/null . x.sh; $T a",
        "T=ls; <f . x.sh; $T a",
        "T=ls; >out . x.sh; $T a",
        "T=ls; >& out . x.sh; $T a",
        "T=ls; >&2 . x.sh; $T a",
        "T=ls; source</dev/null ./x.sh; $T a",
        "T=ls; .</dev/null ./x.sh; $T a",
        "T=ls; eval</dev/null \"T=rm\"; $T a",
        "T=ls; .>&2 ./x.sh; $T a",
        "T=ls; printf>f \"$X\" T rm; $T a",
        "T=ls; >|out . x.sh; $T a",
        "T=ls; &>out . x.sh; $T a",
        "T=ls; 2>&- . x.sh; $T a",
        "T=ls; {fd}>out . x.sh; $T a",
        // A `#` in an operand is text, so what follows the brace still runs.
        "T=ls; echo ${X:- #}; T=rm\necho }\nfor i in 1; do $T a; done",
        "T=ls; echo ${X:-${Y} #}; T=rm\necho }\nfor i in 1; do $T a; done",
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
        "T=FOO; for i in 1; do ${T}_BAR=x; done",
        "T=FOO; for i in 1; do A_$T=x; done",
        "T=FOO; for i in 1; do $T+=x; done",
        "T=FOO; for i in 1; do ${T}[1]=x; done",
        "T='a b'; x > $T",
        "T='a b'; x$T",
        // A background or piped assignment whose operator ends its line.
        "T=ls &\nfor f in a; do $T a; done",
        "T=ls |\ncat; $T a",
        "true ||\nT=ls; $T a",
        "false &&\n\nT=ls; $T a",
        "false && # note\nT=ls; $T a",
        // An argument spelled like a closing keyword.
        "if false; then echo done; T=ls; fi; $T a",
        "while false; do echo done; T=ls; done; $T a",
        "T=ls; if true; then echo fi; T=rm; fi; $T a",
        // A name built where the text does not spell it.
        "T=ls; N=AT; export \"${N:1}=rm\"; for f in a; do $T $f; done",
        "T=ls; read \"$N\"; $T a",
        "T=ls; read -r $N; $T a",
        "T=ls; declare \"$N\"=rm; $T a",
        "T=ls; if true; then local $N=rm; fi; $T a",
        "T=ls; typeset -n R=X; $T a",
        "T=ls; readonly \"$N\"; $T a",
        "T=ls; unset \"$N\"; $T a",
        "T=ls; printf -v \"$N\" rm; $T a",
        "T=ls; print -v $N rm; $T a",
        "T=ls; wait -p \"$N\"; $T a",
        "T=ls; mapfile $N < x; $T a",
        "T=ls; set -A $N rm; $T a",
        "T=ls; coproc $N { x; }; $T a",
        "T=ls; read N V <<'EOF'\nT cat\nEOF\ncompgen -V \"$N\" -W \"$V\"; for f in a; do $T $f; done",
        "T=ls; re'ad' \"$N\"; $T a",
        "T=ls; command read \"$N\"; $T a",
        "T=ls; : ${!N:=rm}; $T a",
        "T=ls; : ${(P)N::=rm}; $T a",
        "T=ls; (( $N = 1 )); $T a",
        "T=ls; echo $((  $N = 1 )); $T a",
        "T=read; $T N; $T a",
        // A builtin only a later pass spells.
        "N=; T=ls; E=re; ${E}ad \"${N:-T}\" <<<x; for i in 1; do $T a; done",
        "T=ls; E=ev; ${E}al \"$X\"; $T a",
        // A `#` that opens no comment, and a blank the shell does not split at.
        "T=ls; echo x\\ #; T=cat\nfor i in 1; do $T a; done",
        "T=ls; echo x\\\n#; T=cat\nfor i in 1; do $T a; done",
        "T=ls; (true)# '\nT=cat; $T a # '",
        "T=ls\u{a0}X=cat; printf '%s\\n' \"$T\"",
        // One word that a joined line break runs through.
        "T=ls\\\nX=rm; $T a",
        "T=ls\\\nx; $T a",
        // Text an operator reads.
        "T=a; echo ${X/$T/b}",
        "T=a; echo \"${X:-$T}\"",
        "T=/; echo \"${X/$(echo })$T/}\"",
        "T=/; echo ${Y:-$(echo })$T}",
        "T=/; echo \"$(echo \"${X/$T/}\")\"",
        // Arithmetic in an operand or a heredoc body sets the name.
        "T=2; X=ab; : \"${X:T=3}\"; echo $T",
        "T=2; X=ab; : <<EOF\n${X:T=3}\nEOF\necho $T",
        "T=2; X=ab; : <<EOF\n${X:${Y}T=3}\nEOF\necho $T",
        "T=2; : <<EOF\n${T:=3} $[T++]\nEOF\necho $T",
        "T=2; : \"$[T=3]\"; echo $T",
        // The shell takes a heredoc's delimiter as written.
        "T=END; cat <<DOC_$T\na\nDOC_$T\nls",
        "T=END; cat <<- DOC_$T\na\nDOC_$T\nls",
        // Braces expand before the name does.
        "T=1; for i in {$T..3}; do echo $i; done",
        "T=a,b; echo {$T}",
        "T=1.; echo {$T.3}",
        "T='a b'; $T/{x,y}",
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
/// A program or file a literal setting names gets the answer its typed-out
/// spelling gets, and never a quieter one than a review.
#[test]
fn a_literal_setting_is_judged_as_the_text_it_holds() {
    for (named, plain) in [
        (
            "X=rm; for f in a b; do $X $f; done",
            "for f in a b; do rm $f; done",
        ),
        (
            "P=/bin/rm; for f in a; do $P \"$f\"; done",
            "for f in a; do /bin/rm \"$f\"; done",
        ),
        (
            "f=src/main.rs; n=$(grep -n main $f | cut -d: -f1); kill $((n))",
            "n=$(grep -n main src/main.rs | cut -d: -f1); kill $((n))",
        ),
    ] {
        let (action, reason) = verdict(named);
        let (typed, _) = verdict(plain);
        assert_eq!(action, "review", "{named}: {reason}");
        assert!(
            matches!(typed.as_str(), "review" | "sandbox-required"),
            "{plain}: {typed}"
        );
    }
}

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

/// A launcher next to a protected path held in a setting keeps its stop,
/// though the written-out text would only be asked about.
#[test]
fn a_protected_path_in_a_setting_keeps_its_stop_beside_a_launcher() {
    for command in [
        "timeout 5 bash -c 'echo ok'; G=~/.hol-guard; echo x >> $G/config.toml",
        "G=~/.hol-guard; timeout 5 bash -c 'echo ok'; echo x >> $G/config.toml",
        "timeout 5 bash -c 'echo ok'; F=~/.ssh; A=$(cat n); cat $F/id_rsa",
    ] {
        let (action, reason) = verdict(command);
        assert_eq!(action, "block", "{command}: {reason}");
    }
}

/// A command that reaches review for another part of it is still stopped for
/// what a setting spells, as it is with the folder typed out.
#[test]
fn a_block_behind_a_setting_holds_in_a_command_that_asks() {
    for before in [
        "node - <<'E'\nconsole.log(1)\nE\n",
        "A=($(ls docs)); echo ${A[1]}\n",
        "T=$(cat VERSION); B=out/$T; ls $B\n",
    ] {
        let (action, reason) = verdict(before.trim_end());
        assert_ne!(action, "block", "{before}: {reason}");
        for after in [
            "rm -rf ~/Documents",
            "D=~/Documents; rm -rf $D",
            "R=rm; $R -rf ~/Documents",
        ] {
            let (action, reason) = verdict(&format!("{before}{after}"));
            assert_eq!(action, "block", "{before}{after}: {reason}");
        }
        let (action, reason) = verdict(&format!("{before}D=docs; ls $D"));
        assert_ne!(action, "block", "{before}: {reason}");
    }
}

/// Written out, a rule may only fail to read the text. That finds no danger,
/// so the command keeps the approval it already offers.
#[test]
fn a_rule_that_cannot_read_the_text_keeps_the_approval() {
    for command in [
        "R=acme/app\ngh pr diff 8 --repo $R | git -C /tmp/w4 log origin/main..HEAD --oneline",
        "R=acme/app; for i in $(gh api \"repos/$R/actions/runs?per_page=60\" --jq '.workflow_runs[].id'); do gh api \"repos/$R/actions/runs/$i/jobs\" --jq '.jobs[]|.name' </dev/null; done > /tmp/w11.out",
    ] {
        let (action, reason) = verdict(command);
        assert_ne!(action, "block", "{command}: {reason}");
    }
}
