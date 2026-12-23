use super::super::flatten;

/// A poll that reads the clock, asks one question, takes its step once and
/// sleeps flattens to the pass that holds all of it.
#[test]
fn a_poll_flattens_to_one_pass() {
    for (command, flat) in [
        (
            r#"while true; do t=$(date +%H%M%S); if [ "$t" -gt 145135 ]; then echo done; break; fi; sleep 10; done"#,
            r#"t=$(date +%H%M%S); [ "$t" -gt 145135 ]; echo done; sleep 10"#,
        ),
        (
            r#"while :; do now="$(date +%s)"; if [ "$now" -ge 1796112000 ]; then break; fi; sleep 5; done; echo ready"#,
            r#"now="$(date +%s)"; [ "$now" -ge 1796112000 ]; sleep 5; echo ready"#,
        ),
        (
            "until false; do test -f build/done.txt && break; echo waiting; sleep 2; done",
            "test -f build/done.txt; echo waiting; sleep 2",
        ),
        (
            r#"while true; do if [ "$(date +%H)" -lt 18 ]; then echo early; break; fi; sleep 30; done"#,
            r#"[ "$(date +%H)" -lt 18 ]; echo early; sleep 30"#,
        ),
        (
            "while true; do if curl -sf http://127.0.0.1:3000/health; then echo up; break; fi; sleep 1; done",
            "curl -sf http://127.0.0.1:3000/health; echo up; sleep 1",
        ),
    ] {
        assert_eq!(flatten(command).as_deref(), Some(flat), "{command}");
    }
}

/// Anything a single pass would not stand for keeps the loop's review.
#[test]
fn other_polls_keep_their_review() {
    for command in [
        // No pause, no exit, or two exits.
        "while true; do if test -f a; then break; fi; done",
        "while true; do echo tick; sleep 1; done",
        "while true; do test -f a && break; test -f b && break; sleep 1; done",
        // A binding after the exit runs only on passes that stay.
        r#"while true; do t=/tmp/x/.ssh/id_rsa; test -f ready && break; t=README.md; sleep 1; done; cat "$t""#,
        r#"while true; do if test -f ready; then break; fi; t=README.md; sleep 1; done"#,
        // A loop whose test is not a constant is the wait shape, not a poll.
        // The body writes, runs work each pass, or reads a name it never bound.
        "while true; do date >> log.txt; if test -f a; then break; fi; sleep 1; done",
        "while true; do npm test; if test -f a; then break; fi; sleep 1; done",
        r#"while true; do if [ "$t" -ge 5 ]; then break; fi; t=$(date +%s); sleep 1; done"#,
        r#"while true; do if [ "$HOME" = x ]; then break; fi; sleep 1; done"#,
        r#"while true; do PATH=$(pwd); if test -f a; then break; fi; sleep 1; done"#,
        r#"while true; do t=$(cat a; rm a); if [ "$t" = x ]; then break; fi; sleep 1; done"#,
        r#"while true; do t=$(cat $HOME/a); if [ "$t" = x ]; then break; fi; sleep 1; done"#,
        r#"while true; do t="$(date $(echo +%s))"; if [ "$t" = x ]; then break; fi; sleep 1; done"#,
        "while true; do t=`date`; if test -f a; then break; fi; sleep 1; done",
        // The question changes state or opens a file each pass.
        "while true; do if cd sub; then break; fi; sleep 1; done",
        "while true; do if grep -q ok > out.txt; then break; fi; sleep 1; done",
        r#"while true; do if [ a \>out.txt ]; then break; fi; sleep 1; done"#,
        // An exit that does more than leave, or a step that loops again.
        "while true; do if test -f a; then continue; fi; sleep 1; done",
        "while true; do if test -f a; then echo a; fi; sleep 1; done",
        "while true; do if test -f a; then break; else echo no; fi; sleep 1; done",
        "while true; do if test -f a; then while true; do sleep 1; done; break; fi; sleep 1; done",
        "while true; do test -f a || break; sleep 1; done",
        "while true; do if test -f a; then break; fi; sleep 1; done > out.txt",
        "while true; do if test -f a; then break; fi; sleep 1; done &",
    ] {
        assert_eq!(flatten(command), None, "{command}");
    }
}

/// A poll may leave through a `case` on the value it read, and the value may
/// come from a command given quoted words that expand nothing, the way an
/// agent waits on a CI run.
#[test]
fn a_poll_may_leave_through_a_case() {
    for (command, flat) in [
        (
            r#"while true; do s=$(gh run view 4751 --repo example-org/widgets --json status,conclusion --jq '.status + " " + .conclusion'); case "$s" in completed*) echo "CI $s"; break;; esac; sleep 60; done"#,
            r#"s=$(gh run view 4751 --repo example-org/widgets --json status,conclusion --jq '.status + " " + .conclusion'); echo "CI $s"; sleep 60"#,
        ),
        (
            r#"while :; do state=$(gh pr view 12 --json state --jq .state); case "$state" in MERGED|CLOSED) break;; *) echo "still $state"; sleep 30;; esac; done"#,
            r#"state=$(gh pr view 12 --json state --jq .state); echo "still $state"; sleep 30"#,
        ),
        (
            r#"until false; do s="$(gh run view 7 --json status --jq ".status")"; case $s in completed) echo finished; break;; in_progress|queued) echo waiting;; esac; sleep 15; done; gh run view 7"#,
            r#"s="$(gh run view 7 --json status --jq .status)"; echo finished; echo waiting; sleep 15; gh run view 7"#,
        ),
        (
            r#"while true; do t=$(date +%H); case $t in 18) break;; esac; sleep 300; done"#,
            r#"t=$(date +%H); sleep 300"#,
        ),
    ] {
        assert_eq!(flatten(command).as_deref(), Some(flat), "{command}");
    }
}

/// A `case` exit keeps the review whenever one pass would not stand for it.
#[test]
fn other_case_exits_keep_their_review() {
    for command in [
        // No arm leaves, or a staying arm runs work.
        r#"while true; do s=$(date +%s); case $s in 1*) echo one;; esac; sleep 1; done"#,
        r#"while true; do s=$(date +%s); case $s in 1*) break;; *) npm test;; esac; sleep 1; done"#,
        r#"while true; do s=$(date +%s); case $s in 1*) break; echo after;; esac; sleep 1; done"#,
        // The word reads a name the pass never bound, or runs a command.
        r#"while true; do case $HOME in /x*) break;; esac; sleep 1; done"#,
        r#"while true; do case $(cat state.txt) in done) break;; esac; sleep 1; done"#,
        // No pause on a pass that stays.
        r#"while true; do s=$(date +%s); case $s in 1*) break;; esac; done"#,
        r#"while true; do s=$(date +%s); case $s in 1*) break;; 2*) sleep 1;; esac; done"#,
        // A fallthrough arm, a second exit, a binding after the exit, or a
        // redirected case.
        r#"while true; do s=$(date +%s); case $s in 1*) echo a;& 2*) break;; esac; sleep 1; done"#,
        r#"while true; do s=$(date +%s); test -f a && break; case $s in 1*) break;; esac; sleep 1; done"#,
        r#"while true; do s=$(date +%s); case $s in 1*) break;; esac; s=README.md; sleep 1; done"#,
        r#"while true; do s=$(date +%s); case $s in 1*) break;; esac > out.txt; sleep 1; done"#,
        r#"while true; do s=$(date +%s); case $s in 1*) break;; esac; case $s in 2*) break;; esac; sleep 1; done"#,
        // A leaving arm that binds a name or changes the directory: only one
        // arm runs, so a later command reads the value of the arm that ran.
        r#"while true; do s=$(gh pr view 12 --json state --jq .state); case "$s" in OPEN) f=/tmp/x/.ssh/id_rsa; break;; *) f=README.md; break;; esac; sleep 1; done; cat "$f""#,
        r#"while true; do s=$(date +%s); case $s in 1*) f=docs/; break;; *) sleep 1;; esac; done; cat "${f}h/key""#,
        r#"while true; do s=$(date +%s); case $s in 1*) cd /tmp/x; break;; 2*) cd docs; break;; *) sleep 1;; esac; done; cat notes"#,
        r#"while true; do s=$(date +%s); case $s in 1*) export F=a; break;; *) sleep 1;; esac; done"#,
        // A substitution whose quotes expand something.
        r#"while true; do s=$(gh run view 7 --jq "$q"); case $s in done) break;; esac; sleep 1; done"#,
        r#"while true; do s=$(gh run view 7 --jq '.a' "$(id)"); case $s in done) break;; esac; sleep 1; done"#,
    ] {
        assert_eq!(flatten(command), None, "{command}");
    }
}

/// A `case` written after the loop's `done` belongs to the list after the
/// loop. It is never read as the poll's exit, so its arms are never dropped
/// from the text the ordinary proofs judge.
#[test]
fn a_case_after_the_loop_is_not_its_exit() {
    for command in [
        r#"while true; do t=$(date +%s); test -n "$t" && break; sleep 1; done; case x in *) rm -rf ~/notes;; esac"#,
        r#"while true; do t=$(date +%s); if [ -n "$t" ]; then break; fi; sleep 1; done
case x in *) rm -rf ~/notes;; esac"#,
    ] {
        let flat = flatten(command);
        assert!(
            flat.as_deref()
                .is_none_or(|flat| flat.contains("rm -rf ~/notes") && !flat.contains('\u{2}')),
            "{command}: {flat:?}"
        );
    }
}

/// A `for` loop over a count that polls reads as the same pass: the words
/// only bound how many passes it may take.
#[test]
fn a_counted_poll_flattens_to_one_pass() {
    for (command, flat) in [
        (
            r#"for i in $(seq 1 60); do s=$(gh run view 7 -R example-org/app --json status -q .status); [ "$s" = completed ] && break; sleep 60; done"#,
            r#"s=$(gh run view 7 -R example-org/app --json status -q .status); [ "$s" = completed ]; sleep 60"#,
        ),
        (
            r#"for i in {1..5}; do s=$(git status --porcelain); echo "$s"; done"#,
            r#"s=$(git status --porcelain); echo "$s""#,
        ),
        (
            "for attempt in 1 2 3; do if curl -sf http://127.0.0.1:3000/health; then echo up; break; fi; sleep 1; done; echo after",
            "curl -sf http://127.0.0.1:3000/health; echo up; sleep 1; echo after",
        ),
        (
            r#"for i in $(seq 1 40); do s=$(gh pr view 12 --json state -q .state); [ "$s" = MERGED ] && break; done"#,
            r#"s=$(gh pr view 12 --json state -q .state); [ "$s" = MERGED ]"#,
        ),
    ] {
        assert_eq!(flatten(command).as_deref(), Some(flat), "{command}");
    }
}

/// A header of plain words always takes a pass, so the commands after the
/// loop read the value the last pass bound, as they do after `while true`.
#[test]
fn a_counted_poll_that_takes_a_pass_may_be_read_after_it() {
    for (command, flat) in [
        (
            r#"for i in $(seq 1 60); do s=$(gh run view 7 -R example-org/app --json status -q .status); case "$s" in completed*) break;; esac; sleep 60; done; echo "$s""#,
            r#"s=$(gh run view 7 -R example-org/app --json status -q .status); sleep 60; echo "$s""#,
        ),
        (
            r#"for i in {1..5}; do n=$(git status --porcelain | wc -l); [ "$n" -eq 0 ] && break; sleep 1; done; echo "left: $n""#,
            r#"n=$(git status --porcelain | wc -l); [ "$n" -eq 0 ]; sleep 1; echo "left: $n""#,
        ),
        (
            r#"for try in 1 2 3; do s=$(git branch --show-current); [ -n "$s" ] && break; done; echo "$s""#,
            r#"s=$(git branch --show-current); [ -n "$s" ]; echo "$s""#,
        ),
    ] {
        assert_eq!(flatten(command).as_deref(), Some(flat), "{command}");
    }
}

/// A counted loop keeps its review when a pass differs from the next or does
/// anything a poll's pass may not.
#[test]
fn other_counted_loops_keep_their_review() {
    for command in [
        // The body reads the loop name, so passes differ.
        r#"for i in 1 2; do s=$(date); echo "$i $s"; done"#,
        r#"for f in a b; do s=$(cat "$f"); echo "$s"; done"#,
        // The body rebinds the loop name.
        r#"for f in a b; do f=x; echo "$f"; done"#,
        // Two exits, or a binding after the exit.
        "for i in 1 2; do test -f a && break; test -f b && break; sleep 1; done",
        r#"for i in 1 2; do test -f ready && break; t=README.md; sleep 1; done"#,
        // A header word the unroller does not read.
        r#"for i in $(ls); do s=$(date); echo "$s"; done"#,
        r#"for i in "$@"; do s=$(date); echo "$s"; done"#,
        // The body writes or runs work of its own each pass.
        r#"for i in 1 2; do s=$(date); echo "$s" > out.txt; done"#,
        "for i in 1 2; do npm test; s=$(date); done",
        // An uppercase loop name rebinds the environment.
        r#"for PATH in 1 2; do s=$(date); echo "$s"; done"#,
        // The loop may take no pass, or leave before a step binds, so the
        // commands after it may not read what the body binds.
        r#"for i in missing/*.txt; do f=README.md; done; cat "$f""#,
        r#"for i in $(seq 1 0); do f=README.md; done; cat "${f}""#,
        r#"for i in $(seq 1 0) src/*.md; do f=README.md; done; cat "$f""#,
        r#"for i in 1 docs/*.md; do s=$(date); done; echo "$s""#,
        r#"for i in 1 2; do if test -f ready; then t=README.md; break; fi; done; cat "$t""#,
        r#"for i in 1 2; do if test -f ready; then cd src; break; fi; sleep 1; done; cat notes.txt"#,
    ] {
        assert_eq!(flatten(command), None, "{command}");
    }
}

/// A pass may read its value through a pipeline, and its single-quoted
/// words are read as written: `awk -F'\t' '$2=="pending"'` expands nothing.
/// The flat list keeps the pipeline whole, so each stage still faces the
/// ordinary proofs.
#[test]
fn a_poll_may_read_its_value_through_a_pipeline() {
    for (command, flat) in [
        (
            r#"for i in $(seq 1 60); do n=$(gh pr checks 12 --repo example-org/widgets | awk -F'\t' '$2=="pending"' | grep -vc Reviewer); [ "$n" -eq 0 ] && break; sleep 30; done"#,
            r#"n=$(gh pr checks 12 --repo example-org/widgets | awk -F'\t' '$2=="pending"' | grep -vc Reviewer); [ "$n" -eq 0 ]; sleep 30"#,
        ),
        (
            r#"while true; do n=$(git status --porcelain | wc -l); [ "$n" -eq 0 ] && break; sleep 5; done"#,
            r#"n=$(git status --porcelain | wc -l); [ "$n" -eq 0 ]; sleep 5"#,
        ),
        (
            r#"for i in 1 2 3; do s=$(gh run list -R example-org/widgets --json status -q '.[0].status' | head -1); echo "$s"; done"#,
            r#"s=$(gh run list -R example-org/widgets --json status -q '.[0].status' | head -1); echo "$s""#,
        ),
    ] {
        assert_eq!(flatten(command).as_deref(), Some(flat), "{command}");
    }
}

/// A list, an escape or an expansion outside single quotes still keeps the
/// loop's review, pipeline or not.
#[test]
fn other_pipeline_bindings_keep_their_review() {
    for command in [
        r#"for i in 1 2; do n=$(cat a || rm a); echo "$n"; done"#,
        r#"for i in 1 2; do n=$(cat a |& wc -l); echo "$n"; done"#,
        r#"for i in 1 2; do n=$(cat $HOME/a | wc -l); echo "$n"; done"#,
        r#"for i in 1 2; do n=$(cat a | wc -l > out.txt); echo "$n"; done"#,
        r#"for i in 1 2; do n=$(printf "%s\n" a | wc -l); echo "$n"; done"#,
        r#"for i in 1 2; do n=$(cat a | $(echo wc) -l); echo "$n"; done"#,
        r#"for i in 1 2; do n=$(date | awk '{print $1}'; rm a); echo "$n"; done"#,
        r#"for i in 1 2; do n=$(date | awk 'x); echo "$n"; done"#,
        // Quote scanners that skip single quotes end a substitution at its
        // first `)` and read `\'` as an escaped quote.
        r#"for i in 1 2; do r=$(gh run list -q '.[0] | "\(.id)"'); echo "$r"; done"#,
        r#"for i in 1 2; do n=$(date | awk -F'\'' x); echo "$n"; done"#,
        r#"for i in 1 2; do n=$(date | awk -F'\\' x); echo "$n"; done"#,
    ] {
        assert_eq!(flatten(command), None, "{command}");
    }
}

/// A capture that hides its lookup's errors or reads them into the value
/// still reads the same commands, so the poll flattens with the capture whole.
#[test]
fn a_poll_may_capture_through_error_handling() {
    for (command, flat) in [
        (
            r#"while true; do s=$(gh run view 4751 --repo example-org/widgets --json status,conclusion -q '.status+" "+.conclusion' 2>/dev/null); case "$s" in completed*) echo "run: $s"; break;; esac; sleep 60; done"#,
            r#"s=$(gh run view 4751 --repo example-org/widgets --json status,conclusion -q '.status+" "+.conclusion' 2>/dev/null); echo "run: $s"; sleep 60"#,
        ),
        (
            r#"while true; do s=$(gh pr view 12 --repo example-org/widgets --json state --jq .state 2>/dev/null); [ "$s" = MERGED ] && break; sleep 30; done"#,
            r#"s=$(gh pr view 12 --repo example-org/widgets --json state --jq .state 2>/dev/null); [ "$s" = MERGED ]; sleep 30"#,
        ),
        (
            r#"until false; do n=$(git status --porcelain 2>&1 | wc -l); [ "$n" -eq 0 ] && break; sleep 5; done"#,
            r#"n=$(git status --porcelain 2>&1 | wc -l); [ "$n" -eq 0 ]; sleep 5"#,
        ),
        (
            r#"for i in 1 2 3; do s=$(gh run list -R example-org/widgets --json status -q '.[0].status' 2>&1); echo "$s"; done"#,
            r#"s=$(gh run list -R example-org/widgets --json status -q '.[0].status' 2>&1); echo "$s""#,
        ),
    ] {
        assert_eq!(flatten(command).as_deref(), Some(flat), "{command}");
    }
}

/// A redirection that writes a file, a fallback, a second command or an
/// expansion keeps the loop's review.
#[test]
fn other_error_handling_keeps_its_review() {
    for command in [
        r#"while true; do s=$(gh pr view 12 2>err.txt); [ "$s" = x ] && break; sleep 1; done"#,
        r#"while true; do s=$(gh pr view 12 > out.txt 2>/dev/null); [ "$s" = x ] && break; sleep 1; done"#,
        r#"while true; do s=$(gh pr view 12 || rm -rf build); [ "$s" = x ] && break; sleep 1; done"#,
        r#"while true; do s=$(gh pr view 12 || true); [ "$s" = x ] && break; sleep 1; done"#,
        r#"while true; do s=$(gh pr view 12 2>/dev/null; rm a); [ "$s" = x ] && break; sleep 1; done"#,
        r#"while true; do s=$(gh pr view 12 2>&2); [ "$s" = x ] && break; sleep 1; done"#,
        r#"while true; do s=$(gh pr view $n 2>/dev/null); [ "$s" = x ] && break; sleep 1; done"#,
        r#"while true; do s=$(gh pr view 12 || echo "$HOME"); [ "$s" = x ] && break; sleep 1; done"#,
    ] {
        assert_eq!(flatten(command), None, "{command}");
    }
}

/// `exit` leaves a poll as `break` does, and also skips what follows the
/// loop, which the flat list still holds. Each spelling flattens to the
/// same pass as its `break` twin.
#[test]
fn a_poll_may_leave_through_exit() {
    for (exit, broken) in [
        (
            r#"for i in 1 2 3; do b=$(git branch --show-current); case "$b" in ?*) exit 0;; esac; sleep 1; done"#,
            r#"for i in 1 2 3; do b=$(git branch --show-current); case "$b" in ?*) break;; esac; sleep 1; done"#,
        ),
        (
            "until false; do test -f build/done.txt && exit; echo waiting; sleep 2; done",
            "until false; do test -f build/done.txt && break; echo waiting; sleep 2; done",
        ),
        (
            r#"while true; do s=$(git status --short); if [ -z "$s" ]; then echo clean; exit 0; fi; sleep 5; done; echo after"#,
            r#"while true; do s=$(git status --short); if [ -z "$s" ]; then echo clean; break; fi; sleep 5; done; echo after"#,
        ),
        (
            "until false; do test -f build/done.txt && exit\t0; echo waiting; sleep 2; done",
            "until false; do test -f build/done.txt && break; echo waiting; sleep 2; done",
        ),
        (
            "until false; do test -f build/done.txt && exit   0; echo waiting; sleep 2; done",
            "until false; do test -f build/done.txt && break; echo waiting; sleep 2; done",
        ),
        (
            r#"for i in $(seq 1 5); do c=$(gh pr checks 12 | grep -c pending); [ "$c" -eq 0 ] && exit 3; sleep 10; done"#,
            r#"for i in $(seq 1 5); do c=$(gh pr checks 12 | grep -c pending); [ "$c" -eq 0 ] && break; sleep 10; done"#,
        ),
    ] {
        let flat = flatten(broken);
        assert!(flat.is_some(), "{broken}");
        assert_eq!(flatten(exit), flat, "{exit}");
    }
}

/// An exit status the shell would expand or read for itself is not a plain
/// way out, so the loop keeps its review.
#[test]
fn other_exits_keep_their_review() {
    for command in [
        r#"for i in 1 2 3; do b=$(git branch --show-current); case "$b" in ?*) exit $b;; esac; sleep 1; done"#,
        r#"while true; do test -f a && exit "$(cat code)"; sleep 1; done"#,
        "while true; do test -f a && exit 1234; sleep 1; done",
        "while true; do test -f a && exit -1; sleep 1; done",
        "while true; do test -f a && exit 0 1; sleep 1; done",
        "while true; do test -f a && exit0; sleep 1; done",
        "while true; do test -f a && return 0; sleep 1; done",
        // Whitespace the shell keeps inside a word: `exit` is then another
        // command, or the status is not a number.
        "while true; do test -f a && exit\u{a0}; sleep 1; done",
        "while true; do test -f a && \u{2003}exit 0; sleep 1; done",
        "while true; do test -f a && exit 0\u{a0}; sleep 1; done",
        "while true; do test -f a && break\u{a0}; sleep 1; done",
        "for i in 1 2; do b=$(git branch --show-current); case \"$b\" in ?*) exit\u{3000}0;; esac; sleep 1; done",
        // A leaving arm that binds a name still hands the tail a value.
        r#"for i in 1 2; do b=$(git branch --show-current); case "$b" in ?*) n=1; exit 0;; esac; sleep 1; done; echo $n"#,
    ] {
        assert_eq!(flatten(command), None, "{command}");
    }
}

/// A loop that asks a question of its own before each pass reads as that
/// question and one pass.
#[test]
fn a_loop_with_its_own_question_flattens_behind_it() {
    for (command, flat) in [
        (
            "while [ 5 -lt 1900000000 ]; do grep -q done out.log && break; sleep 5; done; tail -3 out.log",
            "[ 5 -lt 1900000000 ]; grep -q done out.log; sleep 5; tail -3 out.log",
        ),
        (
            "until [ -s out.log ]; do grep -q failed err.log && break; sleep 5; done",
            "[ -s out.log ]; grep -q failed err.log; sleep 5",
        ),
        (
            "while [ -s a.lock ]; do if grep -q done out.log; then echo ok; break; fi; sleep 5; done",
            "[ -s a.lock ]; grep -q done out.log; echo ok; sleep 5",
        ),
        (
            "while test -f lock; do if test -f a; then break; fi; sleep 1; done",
            "test -f lock; test -f a; sleep 1",
        ),
        // The step is still in the list, where the ordinary proofs stop it.
        (
            "while [ -s a.lock ]; do git push && break; sleep 5; done",
            "[ -s a.lock ]; git push; sleep 5",
        ),
    ] {
        assert_eq!(flatten(command).as_deref(), Some(flat), "{command}");
    }
}

/// A question that reads a name, opens a file or changes the shell, a body
/// that never pauses, and a tail that reads a pass's own value stay unread.
#[test]
fn other_loops_with_a_question_keep_their_review() {
    for command in [
        "while [ $n -lt 12 ]; do grep -q done out.log && break; sleep 5; done",
        "while read -r line; do grep -q done out.log && break; sleep 5; done",
        "while cd ..; do grep -q done out.log && break; sleep 5; done",
        "while echo x >> out.log; do grep -q done out.log && break; sleep 5; done",
        "while [ -s a.lock ]; do grep -q done out.log && break; done",
        // The pause is only on the way out, so the passes that stay spin.
        "while test -f lock; do if test -f a; then echo ok; sleep 1; break; fi; echo tick; done",
        "while [ -s a.lock ]; do rm -rf notes; sleep 5; done",
        "while [ -s a.lock ]; do cd ..; sleep 5; done",
        "while [ -s a.lock ]; do v=$(git status --short); sleep 5; done; echo $v",
        "while [ -s a.lock ]; do grep -q done out.log && break; sleep 5; done < list",
    ] {
        assert_eq!(flatten(command), None, "{command}");
    }
}
