use super::{prints_count, prints_one_count};

#[test]
fn a_pipeline_ending_in_a_counter_prints_only_a_count() {
    for body in [
        "git status --porcelain | wc -l",
        "pgrep cargo | wc -l",
        "ls dist | wc -l",
        "wc -l < out.log",
        "wc -c <out.log",
        "find . -name '*.log' | wc -l",
        "find . -name \"*.log\" | wc -l",
        "grep -c 'a[0-9]' out.log",
        "grep -c ok out.log",
        "grep -ci 'test result' out.log",
        "grep -c -E 'ok|done' out.log",
        "grep ok out.log | grep -vc warn",
        "sysctl -n vm.loadavg | awk '{print int($2)}'",
        "uptime | awk '{ print int($10) }'",
        "grep ok out.log | awk 'END { print NR }'",
        "awk '{print int($1)}' load.txt",
        "wc -l < out.log | tr -d ' '",
        "ls dist | wc -l | tr -d '[:space:]'",
        "git rev-list --count HEAD",
        "git rev-list --count origin/main..HEAD",
        "date +%s",
        "id -u",
    ] {
        assert!(prints_count(body), "{body}");
    }
}

#[test]
fn a_pipeline_that_can_print_other_text_is_not_a_count() {
    for body in [
        // A file operand or a second file adds a name to the count.
        "wc -l out.log",
        "wc -l a.log b.log",
        "wc -l out.log | tr -d ' '",
        // Without `tr`, the counter prints the value, errors included.
        "grep -c ok missing.log 2>&1 | tr -d ' '",
        "tr -d ' '",
        "wc -l < out.log | tr -d 0",
        "wc -l < out.log | tr ' ' a",
        "grep -c ok a.log b.log",
        "grep ok out.log | grep -c warn extra.log",
        "grep -cH ok out.log",
        "grep -rc ok .",
        "grep -c --include=x ok .",
        "grep -c -e ok out.log",
        // No count at all, or a count beside other text.
        "grep ok out.log",
        "wc out.log",
        "wc -lc",
        "pgrep -c cargo",
        "sysctl -n vm.loadavg | awk '{print $2}'",
        "awk '{print int($2), $1}' out.log",
        "awk '{system(\"id\")}'",
        "git rev-list HEAD",
        "date",
        "id",
        // Not one pipeline of plain words.
        "wc -l < out.log; cat out.log",
        "grep -c ok out.log || echo 0",
        "grep -c ok out.log && echo 0",
        "grep -c ok out.log &",
        "grep -c ok out.log 2>/dev/null",
        "grep -c ok $LOG",
        "grep -c ok \"$LOG\"",
        "grep -c ok `ls`",
        "grep -c ok \\out.log",
        "wc -l <(cat out.log)",
        "cat out.log |& wc -l",
        "cat out.log | | wc -l",
        "grep -c 'ok out.log",
        "",
        // A quoted `<` is a file operand, not a redirect.
        "wc -l '<' 'x[1].log'",
        "wc -l \"<\" out.log",
        // An unquoted glob, brace, `~` or `=` expands into file names.
        "grep -c ok *.log",
        "grep -c ok out.{log,old}",
        "grep -c ok out.lo?",
        "grep -c ok out[12].log",
        "grep -c . README.md{,x}",
        "wc -l < *.log",
        "grep -c ok ~/out.log",
        "grep -c ok =out.log",
        // zsh EXTENDED_GLOB operators expand into file names as well.
        "grep -c ok ^out.log",
        "grep -c ok o#ut.log",
        "wc -l < ^out.log",
    ] {
        assert!(!prints_count(body), "{body}");
    }
}

/// A pattern names the files an earlier stage reads. The last stage counts
/// what that one prints, whichever files they are.
#[test]
fn an_earlier_stage_may_name_its_files_by_a_pattern() {
    for body in [
        "ls *.html | wc -l",
        "ls src/**/*.rs | wc -l",
        "ls notes-?.md 2>/dev/null | wc -l",
        "grep -l tours *.html | wc -l",
        "grep -l 'tours' *.html | wc -l | tr -d ' '",
        "cat *.csv | grep -c 'a*b'",
        "cat logs/*.txt | sort | awk 'END { print NR }'",
    ] {
        assert!(prints_count(body), "{body}");
        assert!(prints_one_count(body), "{body}");
    }
    for body in [
        // The stage that prints names each of several files.
        "grep -c ok *.log | tr -d ' '",
        "cat a.log | grep -c ok *.log",
        "cat *.txt | wc -l *.log",
        "wc -l < *.log | tr -d ' '",
        "ls *.html",
        "ls *.html | cat",
        // The first file could be a program, or its name one.
        "awk *.awk | wc -l",
        "sed s/*/y/e notes.md | wc -l",
        "*.sh | wc -l",
        "X=1 ls *.html | wc -l",
        // Other forms the shell expands keep the old reading.
        "ls {a,b}*.html | wc -l",
        "ls [ab]*.html | wc -l",
        "ls ~/*.html | wc -l",
        "ls ^*.html | wc -l",
        "ls *(e:id:) | wc -l",
        "ls *.html | wc -l > out*.txt",
    ] {
        assert!(!prints_count(body), "{body}");
    }
}

/// A stage before the last may drop its errors or pass them on: the last
/// stage alone writes the value, and keeps its own errors out of it.
#[test]
fn an_earlier_stage_may_drop_or_pass_on_its_errors() {
    for body in [
        "git status --porcelain 2>&1 | wc -l",
        "git status --porcelain 2>/dev/null | wc -l",
        "pgrep cargo 2>&1 | grep -v x 2>/dev/null | wc -l",
    ] {
        assert!(prints_count(body), "{body}");
    }
    for body in [
        "git status --porcelain | wc -l 2>&1",
        "git status --porcelain | wc -l 2>/dev/null",
        "grep -c ok out.log 2>&1",
        // A file target, another descriptor, a quoted or split `2`.
        "git status --porcelain 2>err.txt | wc -l",
        "git status --porcelain 2>&2 | wc -l",
        "git status --porcelain 2>/dev/nullx | wc -l",
        "git status --porcelain '2'>/dev/null | wc -l",
        "git status --porcelain 2 >/dev/null | wc -l",
        "git status --porcelain x2>/dev/null | wc -l",
        "git status --porcelain >/dev/null | wc -l",
    ] {
        assert!(!prints_count(body), "{body}");
    }
}
