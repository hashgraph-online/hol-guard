use super::{quoted_pipe, substitutions_only_read};

#[test]
fn a_substitution_that_prints_what_it_reads_is_accepted() {
    for text in [
        "bash scripts/run.sh $(git rev-parse HEAD | cut -c1-12)",
        "bash scripts/run.sh $(git rev-parse --short HEAD 2>/dev/null)",
        r#"bash ./tools/check.sh 42 "$(cat VERSION)""#,
        "sh tools/notify.sh $(date +%s)",
        "python3 tools/report.py --since $(git log -1 --format=%cs)",
        "bash tools/run.sh $(shasum -a 256 a.js | awk '{print $1}')",
        "bash tools/run.sh $(awk -F, -v n=2 '{print $n}' a.csv)",
        "bash tools/run.sh $(awk -F : -- '{print $1}' a.txt)",
        "bash tools/run.sh $(date -u -d 2020-01-01 +%s)",
        "bash tools/run.sh $((1 + 2))",
        "bash tools/run.sh $(git log -1 --oneline --no-decorate)",
        "bash tools/run.sh $(git describe --tags --abbrev=0)",
        // Text in single quotes or behind an escape substitutes nothing.
        "bash tools/run.sh '$(cp a b)' $(date +%s)",
        r"bash tools/run.sh \$(cp a b) $(date +%s)",
        "bash tools/run.sh 42",
    ] {
        assert!(substitutions_only_read(text), "{text}");
    }
}

#[test]
fn a_substitution_that_could_write_or_run_a_helper_is_refused() {
    for text in [
        // Writes the script before it is read by the shell.
        "bash tools/run.sh $(cp payload.txt tools/run.sh; date +%s)",
        "bash tools/run.sh $(cp payload.txt tools/run.sh && date +%s)",
        "bash tools/run.sh $(date +%s > tools/run.sh)",
        "bash tools/run.sh $(tee tools/run.sh < payload.txt)",
        "bash tools/run.sh $(git checkout HEAD~1 -- tools/run.sh)",
        "bash tools/run.sh $(git log --output=tools/run.sh -1)",
        "bash tools/run.sh $(git log -1 -p)",
        "bash tools/run.sh $(git log -1 '--ext-diff')",
        "bash tools/run.sh $(date -s 2020-01-01)",
        "bash tools/run.sh $(date --set=2020-01-01)",
        // Options that turn on a diff can run a configured textconv helper.
        "bash tools/run.sh $(git log -1 -U0)",
        "bash tools/run.sh $(git log -1 --unified=0)",
        "bash tools/run.sh $(git log -1 -W)",
        "bash tools/run.sh $(git log -1 --stat)",
        "bash tools/run.sh $(git log -1 -Gx)",
        "bash tools/run.sh $(git describe --dirty)",
        // An expansion may spell a writing option once it runs.
        r#"bash tools/run.sh $(git log -1 "$flags")"#,
        "bash tools/run.sh $(git log -1 $flags)",
        r#"bash tools/run.sh $(git rev-parse "${ref}")"#,
        // `%G` runs the configured signature verifier.
        "bash tools/run.sh $(git log -1 --format=%G?)",
        "bash tools/run.sh $(git log -1 '--pretty=format:%GS')",
        "bash tools/run.sh $(git rev-list -1 --format=%GK HEAD)",
        "bash tools/run.sh $(awk -f prog.awk a.txt)",
        // gawk loads a program file, or writes one.
        "bash tools/run.sh $(awk -E prog.awk a.txt)",
        "bash tools/run.sh $(awk --exec=prog.awk a.txt)",
        "bash tools/run.sh $(awk '@include \"prog.awk\"' a.txt)",
        "bash tools/run.sh $(awk -o tools/run.sh '{print}' a.txt)",
        // getopt clusters and abbreviates options, so a writing or loading
        // option hides behind another letter or a long-name prefix.
        "bash s.sh $(awk -bi inplace '{print 1}' s.sh)",
        "bash s.sh $(awk -nf p.awk s.sh)",
        "bash s.sh $(awk --inc inplace '{print 1}' s.sh)",
        "bash s.sh $(awk '-bi' inplace '{print 1}' s.sh)",
        "bash s.sh $(date -us 2020-01-01)",
        "bash s.sh $(date --se=2020-01-01)",
        "bash tools/run.sh $(awk 'BEGIN { system(\"id\") }')",
        "bash tools/run.sh $(cat a.txt | sh)",
        // awk's own output pipe runs its target through the shell.
        "bash tools/run.sh $(awk 'BEGIN{print \"x\" | cat \"cp p.sh tools/run.sh\"}')",
        "bash tools/run.sh $(awk \"BEGIN{print 1 | \\\"sh\\\"}\")",
        // A backslash keeps the pipe inside the awk program word.
        "bash tools/run.sh $(awk BEGIN{print\\ 1\\|cat\\ \"sh\"})",
        "bash tools/run.sh $(awk \"BEGIN{print \"\\\"\" | cat \"sh\"}\")",
        // A quote that never closes leaves the split unknown.
        "bash tools/run.sh $(awk '{print} a.txt | cat)",
        "bash tools/run.sh $(sed -n p a.txt)",
        "bash tools/run.sh $(LC_ALL=C date)",
        "bash tools/run.sh $(/bin/date)",
        "bash tools/run.sh $(date |)",
        // A double-quoted apostrophe does not open a quote.
        "bash tools/run.sh \"it's $(cp a b)\"",
        "bash tools/run.sh <(cp a b)",
        "bash tools/run.sh `cp a b`",
        // Unterminated.
        "bash tools/run.sh $(date",
    ] {
        assert!(!substitutions_only_read(text), "{text}");
    }
}

#[test]
fn a_pipe_the_shell_keeps_inside_a_word_is_found() {
    for body in [
        "awk 'BEGIN{print 1 | \"sh\"}'",
        "awk BEGIN{print\\ 1\\|cat}",
        "awk \"a\\\"|b\"",
        "awk 'x",
        "awk x\\",
    ] {
        assert!(quoted_pipe(body), "{body}");
    }
    for body in [
        "git rev-parse HEAD | cut -c1-7",
        "awk '{print $1}' a.txt | sort",
        "awk 'a\\' | sort",
        "printf \"%s\\n\" x | sort",
    ] {
        assert!(!quoted_pipe(body), "{body}");
    }
}
