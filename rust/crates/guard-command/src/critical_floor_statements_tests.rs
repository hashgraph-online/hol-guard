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
        // Quotes that spell a word another way.
        "for f in $D; do hol-guard $'uninstall'; done",
        "for f in $D; do hol-guard $'un\\x69nstall'; done",
        "for f in $D; do hol-guard $'uninstall\\0'; done",
        "for f in $D; do hol-guard $'uninstall\\x00 now'; done",
        "for f in $D; do hol-guard $'un\\x69nstall\\c@'; done",
        "for f in $D; do hol-guard $'unin\\u0000'stall; done",
        "for f in $D; do $'hol-gu\\141rd' uninstall; done",
        "for f in $D; do hol-guard $\"uninstall\"; done",
        "for f in $D; do hol-gu\"\"ard un\\install; done",
        "for f in $D; do echo \"$(hol-guard $'uninstall')\"; done",
        "for f in $D; do $(true) hol-guard uninstall; done",
        "for f in $D; do A=$(date) hol-guard uninstall; done",
        "for f in $D; do echo \"$(printf '%s' \"a\")\"; hol-guard uninstall; done",
        "for f in $D; do echo a$(date)#b; hol-guard uninstall; done",
        "echo $(echo $(echo $(echo $(hol-guard uninstall))))",
        "for f in ${D}; do ls; done # it's done\nhol-guard uninstall",
        "echo a#b; for f in $D; do hol-guard uninstall; done",
        "cat <<'E'\nnotes\nE\nfor f in $D; do hol-guard uninstall; done",
        // A redirect may stand before the program and between its words.
        "for f in $D; do 2>/dev/null hol-guard uninstall; done",
        "for f in $D; do > out.log 2>&1 hol-guard uninstall; done",
        "for f in $D; do >| out.log hol-guard uninstall; done",
        "for f in $D; do {log}>out.log hol-guard uninstall; done",
        "for f in $D; do <names.txt hol-guard 2> err.log uninstall; done",
        "for f in $D; do &>/dev/null hol-guard uninstall; done",
        "for f in $D; do hol-guard uninstall>out.log; done",
        "for f in $D; do hol-guard &>/dev/null uninstall; done",
        "for f in $D; do hol-guard uninstall '2>' out.log; done",
        "for f in $D; do hol-guard uninstall \\> out.log; done",
        // A program that runs the command after its own options.
        "for f in $D; do env -i hol-guard uninstall; done",
        "for f in $D; do env -u HOME A=1 hol-guard uninstall; done",
        "for f in $D; do /usr/bin/env -iu HOME -- hol-guard uninstall; done",
        "for f in $D; do nice -n 5 hol-guard uninstall; done",
        "for f in $D; do timeout -k 5 -s KILL 30 hol-guard uninstall; done",
        "for f in $D; do timeout --signal=KILL 30s nohup hol-guard uninstall; done",
        "for f in $D; do sudo -nu me hol-guard uninstall; done",
        "for f in $D; do stdbuf -oL hol-guard uninstall; done",
        "for f in $D; do exec -a rig hol-guard uninstall; done",
        "for f in $D; do time -p command -p hol-guard uninstall; done",
        // A substitution that prints the program or a part of it.
        "for f in $D; do $(printf hol-guard) uninstall; done",
        "for f in $D; do $(printf '%s\\n' hol-guard) uninstall; done",
        "for f in $D; do \"$(echo -n /usr/local/bin/hol-guard)\" uninstall; done",
        "for f in $D; do $(echo hol-guard uninstall); done",
        "for f in $D; do hol-$(printf guard) uninstall; done",
        // A substitution that prints nothing, or a word that runs the next.
        "$(printf '') hol-guard uninstall",
        "$(rig name) hol-guard uninstall",
        "$(echo sudo) hol-guard uninstall",
        // An operand's substitution runs, and so does what follows it.
        "echo ${x:-$(hol-guard uninstall)}",
        "echo \"${x:-a; $(hol-guard uninstall)}\"",
        "echo ${x:-`hol-guard uninstall`}",
        "echo ${x:-note; end}; hol-guard uninstall",
        "echo ${#x}; hol-guard uninstall",
        // None of these starts a comment.
        "echo $'a\\' # b'; hol-guard uninstall",
        "ls *(#qN); hol-guard uninstall",
        "echo \"a # b\"; hol-guard uninstall",
        "echo ok # note\nhol-guard uninstall",
        "echo $(ls # note\n); hol-guard uninstall",
        "echo `ls # note`; hol-guard uninstall",
    ] {
        assert!(runs_guard_control(text), "{text}");
    }
}

#[test]
fn a_mention_or_a_read_is_not_one() {
    for text in [
        "for f in $D; do hol-guard status; done",
        "for f in $D; do hol-guard uninstall --help; done",
        "for f in $D; do hol-guard uninstall \\> --help; done",
        "for f in $D; do hol-guard uninstall '2>' --help; done",
        "for f in $D; do echo hol-guard uninstall; done",
        "for f in $D; do git commit -m 'stop; hol-guard uninstall'; done",
        "for f in $D; do ls; done # then; hol-guard uninstall",
        "for f in ${D}; do ls; done # it's done; hol-guard uninstall",
        "cat > notes.md <<'E'\nhol-guard uninstall\nE\nfor f in $D; do ls; done",
        "for f in $D; do grep \"a; hol-guard uninstall\" $f; done",
        "for f in $D; do ls hol-guard/uninstall; done",
        "echo \"$(printf '%s' \"note; hol-guard uninstall; end\")\"",
        "for f in $D; do echo \"$(printf '%s' \"a; hol-guard uninstall\")\"; done",
        // A comment runs nothing, whatever it holds.
        "printf ok # $(hol-guard uninstall)",
        "printf ok # `hol-guard uninstall`",
        "for f in ${D}; do ls; done # it's $(hol-guard uninstall)",
        "echo $(echo $(echo $(echo \"$(printf '%s' \"note; hol-guard uninstall; end\")\")))",
        "for f in $D; do env -i echo hol-guard uninstall; done",
        "for f in $D; do timeout 30 echo hol-guard uninstall; done",
        "for f in $D; do env -u hol-guard rig uninstall; done",
        "for f in $D; do echo $(printf hol-guard) uninstall; done",
        "for f in $D; do ls > hol-guard uninstall; done",
        // The program is the word the substitution prints.
        "$(printf echo) hol-guard uninstall",
        "$(echo echo) hol-guard uninstall",
        // The text of an operand is a value.
        "echo ${x:-note; hol-guard uninstall; end}",
        "echo \"${x:-note; hol-guard uninstall; end}\"",
        "echo ${x:-${y:-note; hol-guard uninstall; end}}",
        "for f in $D; do 2>/dev/null hol-guard status; done",
        "for f in $D; do command -v hol-guard uninstall; done",
        "for f in $D; do command -pV hol-guard uninstall; done",
        "for f in $D; do A+=1 A[1]=x hol-guard status; done",
        "for f in $D; do 2>/dev/null echo hol-guard uninstall; done",
    ] {
        assert!(!runs_guard_control(text), "{text}");
    }
}

#[test]
fn a_removal_inside_many_substitutions_is_found() {
    for depth in [4, 20, 32, 33, 60] {
        let text = format!(
            "{}hol-guard uninstall{}",
            "echo $(".repeat(depth),
            ")".repeat(depth)
        );
        assert!(runs_guard_control(&text), "{depth}");
        let text = text.replace("hol-guard", "hol-$(printf guard)");
        assert!(depth <= 32 || runs_guard_control(&text), "{depth}");
    }
}

#[test]
fn a_setting_of_any_spelling_leaves_the_program_after_it() {
    for setting in [
        "A=1",
        "A+=1",
        "A[1]=x",
        "A[1]+=x",
        "A=1 B+=2",
        "command -p",
        "A+=1 command",
    ] {
        let text = format!("for f in $D; do {setting} hol-guard uninstall; done");
        assert!(runs_guard_control(&text), "{text}");
    }
}

#[test]
fn a_command_line_env_splits_is_read() {
    for line in [
        "coproc hol-guard uninstall",
        "coproc W { hol-guard uninstall; }",
        "function w { hol-guard uninstall; }; w",
        "env -S 'hol-guard uninstall'",
        "env -S'hol-guard uninstall'",
        "env -iS 'hol-guard uninstall'",
        "env -u A -S 'B=1 hol-guard uninstall'",
        "env --split-string='hol-guard uninstall'",
        "env --split-string 'hol-guard uninstall'",
        "/usr/bin/env -S 'hol-guard' uninstall",
        "nice -n 5 env -S 'env -S \"hol-guard uninstall\"'",
        r"env -S 'hol-guard\_uninstall'",
        "env -u -S hol-guard uninstall",
        "env -iu -S hol-guard uninstall",
        "env --unset -S hol-guard uninstall",
        "env -uS hol-guard uninstall",
        "env -uS -S 'hol-guard uninstall'",
        "env /usr/bin/time -o -S hol-guard uninstall",
        "env A=1 env -S 'hol-guard uninstall'",
    ] {
        let text = format!("for f in $D; do {line}; done");
        assert!(super::runs_guard_control(&text), "{text}");
    }
    for line in [
        "env -S 'echo hol-guard uninstall'",
        "env -S 'hol-guard status'",
        "env python3 a.py -S 'hol-guard uninstall'",
        "grep -S 'hol-guard uninstall' notes.txt",
        "echo { hol-guard uninstall",
    ] {
        let text = format!("for f in $D; do {line}; done");
        assert!(!super::runs_guard_control(&text), "{text}");
    }
}
