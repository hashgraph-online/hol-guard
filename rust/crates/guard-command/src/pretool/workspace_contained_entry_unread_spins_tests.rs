use super::spins;

#[test]
fn a_loop_that_never_pauses_spins() {
    for text in [
        "while true; do echo x; done",
        "while :; do :; done",
        "until false; do ls; done",
        "while [ -s a.ts ]; do if [ -s b.ts ]; then echo ok; sleep 1; break; fi; echo tick; done",
        "while [ -s a.ts ]; do [ -s b.ts ] && sleep 1; echo tick; done",
        "while [ -s a.ts ]; do ls missing || sleep 1; done",
        "while [ -s a.ts ]; do sleep 0; done",
        "while true; do case $a in x) sleep 1;; y) echo y;; *) break;; esac; done",
        "while true; do case $a in x) sleep 1;; esac; done",
        "while true; do [ -s a ] && continue; sleep 1; done",
        "while true; do while true; do sleep 1; break; done; done",
        "for ((;;)); do echo x; done",
        "for ((i = 0; i < 3; )); do echo $i; done",
        "x=$(while true; do echo x; done)",
        "(while true; do echo x; done)",
        "(echo a; while true; do (sleep 1; break); done)",
        // What it changes is not what it asks about, or does not last.
        "n=1; while [ $n -lt 4 ]; do m=$((m+1)); done",
        "n=1; while [ $n -lt 4 ]; do echo x | n=$((n+1)); done",
        "n=1; while [ $n -lt 4 ]; do n=0; n=$((n+1)); done",
        "n=1; while [ $n -lt 4 ]; do (n=$((n+1))); done",
        "n=1; while [ $n -lt 4 ]; do [ -s a ] && n=$((n+1)); done",
        "while true; do n=$((n+1)); echo $n; done",
        "while [ '$n' != 4 ]; do n=$((n+1)); done",
        // It reads the same line each time, or none once the input ends.
        "while read -r line < notes.txt; do echo x; done",
        "while echo x | read -r line; do echo x; done",
        "until read -r line; do echo x; done",
        "bash <<'EOF'\nwhile true; do echo x; done\nEOF",
        // The text does not close what it opens.
        "while true; do echo 'x; done",
    ] {
        assert!(spins(text), "{text}");
    }
}

#[test]
fn a_loop_that_pauses_or_steps_does_not_spin() {
    for text in [
        "echo while; echo until",
        "cat <<'EOF'\nwhile true; do echo x; done\nEOF",
        "while true; do echo x; sleep 1; done",
        "while sleep 1; do echo x; done",
        "while inotifywait src; do echo x; done",
        "while true; do fswatch -1 src; echo x; done",
        "until [ -s a.ts ]; do sleep \"$wait\"; done",
        "until [ -s a.ts ]\ndo\n  echo waiting\n  sleep 5\ndone",
        "while true; do ls a && break || sleep 1; done",
        "while true; do ls a && break; sleep 1; done",
        "while true; do ls a || { echo no; exit 1; }; sleep 1; done",
        "while true; do if ls a; then break; else sleep 1; fi; done",
        "while true; do if ls a; then break; elif ls b; then sleep 2; else sleep 1; fi; done",
        "while true; do case $a in x|y) sleep 1;; *) break;; esac; done",
        "while true; do case \"$a\" in\n  x) echo x; sleep 1 ;;\n  *) exit 0 ;;\nesac; done",
        "(while [ -s a ]; do echo x; sleep 1; done; echo ready)",
        "(echo a; while [ -s a ]; do echo x; sleep 1; done)",
        "for f in a b; do echo $f; done",
        "for ((i = 0; i < 3; i++)); do echo $i; done",
        "for ((i = 0; i < 3; i += 1)) { echo $i; }",
        "n=1; while [ $n -lt 4 ]; do echo \"row $n\"; n=$((n+1)); done",
        "n=1; while ((n < 4)); do echo $n; ((n++)); done",
        "n=1; while (( n < 4 )); do let n=n+1; done",
        "n=1; while [ \"$n\" -lt 4 ]; do n=$(expr \"$n\" + 1); done",
        "n=0; while true; do ls a && break; n=$((n+1)); [ $n -gt 3 ] && exit 1; done",
        "d=$PWD; while [ \"$d\" != / ]; do ls \"$d\"; d=$(dirname \"$d\"); done",
        "s=a,b; while [ -n \"$s\" ]; do echo \"$s\"; s=${s#?}; done",
        "while [ $# -gt 0 ]; do echo \"$1\"; shift; done",
        "while read -r f; do cat \"$f\"; done < names.txt",
        "ls src | while IFS= read -r f; do echo \"$f\"; done",
        "while IFS='|' read -r a b; do echo \"$a\"; done < names.txt",
        "while true; do read -r line || break; echo \"$line\"; done < names.txt",
        "while read -r f; do n=0; while [ $n -lt 2 ]; do n=$((n+1)); done; done < names.txt",
    ] {
        assert!(!spins(text), "{text}");
    }
}
