use super::super::flatten;
use super::spliced_watch;

/// A watch that prints a value when it changes flattens to one pass.
#[test]
fn a_watch_flattens_to_one_pass() {
    for (command, flat) in [
        (
            r#"while true; do s=$(git rev-parse HEAD); echo "$s"; sleep 30; done"#,
            r#"s=$(git rev-parse HEAD); echo "$s"; sleep 30"#,
        ),
        (
            r#"while true; do s=$(git rev-parse HEAD); if [ "$s" != "$p" ]; then echo "$s"; p=$s; fi; sleep 30; done"#,
            r#"s=$(git rev-parse HEAD); [ "$s" != "$p" ]; echo "$s"; sleep 30"#,
        ),
        (
            r#"while true; do s=$(git rev-parse HEAD); [ "$s" != "$p" ] && { echo "$s"; p="$s"; }; sleep 30; done"#,
            r#"s=$(git rev-parse HEAD); [ "$s" != "$p" ]; echo "$s"; sleep 30"#,
        ),
        (
            r#"while true; do s=$(git rev-parse HEAD); [ -n "$s" ] && [ "$s" != "$p" ] && echo "$s"; p=$s; sleep 5; done"#,
            r#"s=$(git rev-parse HEAD); [ -n "$s" ]; [ "$s" != "$p" ]; echo "$s"; sleep 5"#,
        ),
        (
            r#"while true; do s=$(gh pr view 9 --json state --jq .state); [ "$s" = MERGED ] && { echo "$s"; break; }; [ "$s" = CLOSED ] && exit 1; sleep 30; done; echo over"#,
            r#"s=$(gh pr view 9 --json state --jq .state); [ "$s" = MERGED ]; echo "$s"; [ "$s" = CLOSED ]; sleep 30; echo over"#,
        ),
        (
            r#"while true; do s=$(git rev-parse HEAD); if [ "$s" = a1 ]; then echo first; break; elif [ "$s" = b2 ]; then echo second; else echo waiting; fi; sleep 5; done"#,
            r#"s=$(git rev-parse HEAD); [ "$s" = a1 ]; echo first; [ "$s" = b2 ]; echo second; echo waiting; sleep 5"#,
        ),
        // Each keyword may have a line of its own, as a formatter writes it.
        (
            "while true\ndo\n  s=$(git rev-parse HEAD)\n  if\t[ \"$s\" != \"$p\" ]\n  then\n    echo \"$s\"\n    p=\"${s}\"\n  else\n    printf '%-5s\\n' \"$s\"\n  fi\n  sleep 30\ndone",
            r#"s=$(git rev-parse HEAD); [ "$s" != "$p" ]; echo "$s"; printf '%-5s\n' "$s"; sleep 30"#,
        ),
        (
            r#"while true; do s=$(git rev-parse HEAD); [ "$s" = x ]; echo "$s"; sleep 0.5; done"#,
            r#"s=$(git rev-parse HEAD); [ "$s" = x ]; echo "$s"; sleep 0.5"#,
        ),
        // The counter is written out only when a pass reads it.
        (
            r#"for i in $(seq 1 60); do s=$(gh pr view 9 --json state --jq .state); echo "$i $s"; [ "$s" = MERGED ] && break; sleep 30; done"#,
            r#"i=1; s=$(gh pr view 9 --json state --jq .state); echo "$i $s"; [ "$s" = MERGED ]; sleep 30"#,
        ),
        (
            r#"for i in 1 2 3; do s=$(git rev-parse HEAD); [ "$s" = x ] && echo "$s"; sleep 3; done; echo "last: $s""#,
            r#"s=$(git rev-parse HEAD); [ "$s" = x ]; echo "$s"; sleep 3; echo "last: $s""#,
        ),
    ] {
        assert_eq!(flatten(command).as_deref(), Some(flat), "{command}");
    }
}

/// The list in front of a watch may set up the value it compares with.
#[test]
fn a_watch_behind_its_setup_is_written_out_after_it() {
    for (command, flat) in [
        (
            r#"p=""; while true; do s=$(git rev-parse HEAD); if [ "$s" != "$p" ]; then echo "$s"; p=$s; fi; sleep 30; done"#,
            r#"p=""; s=$(git rev-parse HEAD); [ "$s" != "$p" ]; echo "$s"; sleep 30"#,
        ),
        (
            r#"old=$(git rev-parse HEAD); while true; do s=$(git rev-parse HEAD); [ "$s" != "$old" ] && break; sleep 5; done; echo "was $old""#,
            r#"old=$(git rev-parse HEAD); s=$(git rev-parse HEAD); [ "$s" != "$old" ]; sleep 5; echo "was $old""#,
        ),
    ] {
        assert_eq!(spliced_watch(command).as_deref(), Some(flat), "{command}");
    }
    for command in [
        "echo $HOME; while true; do s=$(date); echo \"$s\"; sleep 5; done",
        "export GIT_DIR=x; while true; do s=$(date); echo \"$s\"; sleep 5; done",
        "PATH=docs; while true; do s=$(date); echo \"$s\"; sleep 5; done",
        // The loop may leave the name as the list in front set it.
        "s=main; for i in *.md; do s=$(date); echo \"$s\"; sleep 5; done; cat \"$s\"",
        // The first pass would print the value the list set, later ones not.
        "p=x; while true; do s=$(date); echo \"$p\"; p=$s; sleep 5; done",
        "p=x; while true; do s=$(date); echo \"$p\"; p=\"${s}\"; sleep 5; done",
        "p=x; while true; do s=$(date); [ -n \"$s\" ] && { echo \"$p\"; p=\"${s}\"; }; sleep 5; done",
        "s=''; while true; do echo \"$s\"; s=$(date); sleep 5; done",
        "ls | while true; do s=$(date); echo \"$s\"; sleep 5; done",
        "test -f a && while true; do s=$(date); echo \"$s\"; sleep 5; done",
        "test -f a & while true; do s=$(date); echo \"$s\"; sleep 5; done",
    ] {
        assert_eq!(spliced_watch(command), None, "{command}");
    }
}

/// A watch may leave through a `case` on the value it read.
#[test]
fn a_watch_may_leave_through_a_case() {
    for (command, flat) in [
        (
            r#"while true; do s=$(git rev-parse HEAD); if [ "$s" != "$p" ]; then echo "$s"; p="$s"; fi; case "$s" in a1*) break;; esac; sleep 30; done"#,
            r#"s=$(git rev-parse HEAD); [ "$s" != "$p" ]; echo "$s"; break; sleep 30"#,
        ),
        (
            r#"while true; do s=$(git rev-parse HEAD); [ "$s" != "$p" ] && echo "$s"; p=$s; case "$s" in a1*|b2*) echo over; break;; *) sleep 30;; esac; done; echo end"#,
            r#"s=$(git rev-parse HEAD); [ "$s" != "$p" ]; echo "$s"; echo over; sleep 30; echo end"#,
        ),
    ] {
        let flat = flat.replace("break; ", "");
        assert_eq!(
            flatten(command).as_deref(),
            Some(flat.as_str()),
            "{command}"
        );
        let behind = format!("p=\"\"; {command}");
        let wanted = format!("p=\"\"; {flat}");
        assert_eq!(spliced_watch(&behind).as_deref(), Some(wanted.as_str()));
    }
    for body in [
        // The word, an arm or a copy is more than one pass stands for.
        r#"s=$(date); [ "$s" != "$p" ] && echo "$s"; p=$s; case "$p" in a*) break;; esac; sleep 5"#,
        r#"s=$(date); [ "$s" != "$p" ] && echo "$s"; p=$s; case "$(id)" in a*) break;; esac; sleep 5"#,
        r#"s=$(date); [ "$s" != "$p" ] && echo "$s"; p=$s; case "$s" in a*) sh run.sh;; b*) break;; esac; sleep 5"#,
        r#"s=$(date); [ "$s" != "$p" ] && echo "$s"; p=$s; case "$s" in a*) cat "$p"; break;; esac; sleep 5"#,
        r#"s=$(date); [ "$s" != "$p" ] && echo "$s"; p=$s; case "$s" in a*) cd docs; break;; esac; sleep 5"#,
        r#"s=$(date); [ "$s" != "$p" ] && echo "$s"; p=$s; case "$s" in a*) break;; esac; t=$(date); sleep 5"#,
        // One arm does not pause, or no arm takes the other words.
        r#"s=$(date); [ "$s" != "$p" ] && echo "$s"; p=$s; case "$s" in a*) echo a;; *) sleep 5;; esac"#,
        r#"s=$(date); [ "$s" != "$p" ] && echo "$s"; p=$s; case "$s" in a*) break;; b*) sleep 5;; esac"#,
        r#"s=$(date); [ "$s" != "$p" ] && echo "$s"; p=$s; case "$s" in a*) break;; *) sleep 0;; esac"#,
        // A `case` inside another construct, and a second one.
        r#"s=$(date); [ "$s" != "$p" ] && { echo "$s"; case "$s" in a*) sh run.sh;; esac; break; }; p=$s; sleep 5"#,
        r#"s=$(date); [ "$s" != "$p" ] && echo "$s"; p=$s; case "$s" in a*) break;; esac; case "$s" in b*) break;; esac; sleep 5"#,
        // A copy inside an arm would show the value of another pass.
        r#"s=$(date); echo "$q"; case "$s" in a*) q=$s;; b*) break;; esac; sleep 5"#,
    ] {
        let command = format!("while true; do {body}; done");
        assert_eq!(flatten(&command), None, "{command}");
    }
}

/// Anything one pass would not stand for keeps the loop's review.
#[test]
fn other_watches_keep_their_review() {
    for body in [
        // No lookup, or no pause.
        r#"echo tick; sleep 1"#,
        r#"s=ready; echo "$s"; sleep 1"#,
        r#"s=$(date); echo "$s""#,
        r#"s=$(date); echo "$s"; sleep 0"#,
        r#"s=$(date); echo "$s"; sleep 0.0"#,
        // The value of the pass before it reaches more than a comparison.
        r#"s=$(date); echo "$p"; p=$s; sleep 1"#,
        r#"s=$(date); cat "$p" && break; p=$s; sleep 1"#,
        r#"s=$(date); test -f "$p" && break; p=$s; sleep 1"#,
        r#"s=$(date); [ "$p" -gt 3 ] && break; p=$s; sleep 1"#,
        r#"s=$(date); [ $p = x ] && break; p=$s; sleep 1"#,
        r#"s=$(date); [ "$p[1]" = x ] && break; p=$s; sleep 1"#,
        r#"s=$(date); [ "$s" = x ] && { rm -f "$p"; break; }; p=$s; sleep 1"#,
        // A pass that stays does more than print.
        r#"s=$(date); [ "$s" = x ] && rm -rf docs; sleep 1"#,
        r#"s=$(date); [ "$s" = x ] && { git push; p=$s; }; sleep 1"#,
        r#"s=$(date); if [ "$s" = x ]; then sh run.sh; fi; sleep 1"#,
        r#"s=$(date); if [ "$s" = x ]; then echo a; else sh run.sh; fi; sleep 1"#,
        r#"s=$(date); [ "$s" = x ] || echo a; sleep 1"#,
        r#"s=$(date); echo "$s" > out.txt; sleep 1"#,
        r#"s=$(date); echo "$s" | sh; sleep 1"#,
        // Names that steer the shell, and prints that bind one.
        r#"s=$(date); PATH=$s; sleep 1"#,
        r#"s=$(date); path=$s; sleep 1"#,
        r#"s=$(date); echo "$HOME $s"; sleep 1"#,
        r#"s=$(date); printf -v s x; sleep 1"#,
        r#"s=$(date); printf 'a%n' s; sleep 1"#,
        r#"s=$(date); printf "-v" s x; sleep 1"#,
        r#"s=$(date); printf '%5n' s; sleep 1"#,
        r#"s=$(date); printf '%''n' s; sleep 1"#,
        r#"s=$(date); printf "$s" s; sleep 1"#,
        r#"s=$(date); printf '%d' "$s"; sleep 1"#,
        r#"s=$(date); printf '%*s' "$s" a; sleep 1"#,
        r#"s=$(date); [ "$s" = x ] && { printf '%d' "$s"; break; }; sleep 1"#,
        r#"s=$(date); [ "$s" = x ] && { ! printf '%d' "$s"; break; }; sleep 1"#,
        r#"s=$(date); [ "$s" = x ] && { command printf '%d' "$s"; break; }; sleep 1"#,
        r#"s=$(date); [ "$s" = x ] && { d=docs; echo "$s"; }; sleep 1"#,
        r#"s=$(date); [ "$s" = x ] && { p=$s | sh; echo "$s"; }; sleep 1"#,
        // A lookup after a way out, and a step that changes the shell.
        r#"s=$(date); [ "$s" = x ] && break; t=$(date); sleep 1"#,
        r#"s=$(date); [ "$s" = x ] && { cd docs; break; }; sleep 1"#,
        r#"s=$(date); [ "$s" = x ] && { f=README.md; break; }; sleep 1"#,
    ] {
        let command = format!("while true; do {body}; done");
        assert_eq!(flatten(&command), None, "{command}");
    }
    for command in [
        // The list after the loop reads a name a pass may not have set.
        r#"for i in 1 2; do s=$(date); [ "$s" = x ] && p=$s; sleep 1; done; cat "$p""#,
        r#"for i in 1 2; do s=$(date); [ "$s" = x ] && p=$s; sleep 1; done; echo "${#p}""#,
        r#"for i in 1 2; do s=$(date); [ "$s" = x ] && p=$s; sleep 1; done; echo "${!p}""#,
        r#"for i in 1 2; do s=$(date); [ "$s" = x ] && p=$s; sleep 1; done; echo $((p + 1))"#,
        // A no-break space is part of the word in front of it.
        "while true\u{a0}; do s=$(date); echo \"$s\"; sleep 1; done",
        "until false\u{a0}; do s=$(date); echo \"$s\"; sleep 1; done",
        r#"for i in 1 2; do s=$(date); echo "$i $s"; sleep 1; done; cat "$i""#,
        r#"for f in *.md; do s=$(date); echo "$s"; echo x && break; sleep 1; done; cat "$s""#,
        // The loop's words are not numbers, so its name is not a count.
        r#"for i in a b; do s=$(date); echo "$i $s"; [ "$s" = x ] && break; sleep 1; done"#,
        // Nothing after a loop without an exit runs.
        r#"while true; do s=$(date); echo "$s"; sleep 1; done; echo over"#,
        r#"while true; do s=$(date); echo "$s"; sleep 1; done > out.txt"#,
        r#"while true; do s=$(date); echo "$s"; sleep 1; done &"#,
    ] {
        assert_eq!(flatten(command), None, "{command}");
    }
}
