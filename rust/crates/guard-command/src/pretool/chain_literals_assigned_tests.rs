use super::super::{git_value::COMMIT_VALUE, project};
use super::{display::DISPLAY_VALUE, inline_one};

fn inlined(command: &str) -> Option<(String, String)> {
    inline_one(command).map(|inlined| (inlined.text, inlined.judged))
}

/// Allows `ls`, Git and GitHub reads, and chains of them, as a user's
/// controls would.
fn reads(body: &str) -> bool {
    body.split("; ").all(|part| {
        part == "ls"
            || part.starts_with("git ")
            || part.starts_with("gh ")
            || part.starts_with("echo ")
            || part.starts_with("cd /tmp")
    })
}

#[test]
fn an_assigned_value_is_judged_where_it_runs_and_where_it_is_read() {
    let shown = DISPLAY_VALUE;
    for (command, text, judged) in [
        ("P=$(ls)", "ls".to_owned(), "ls"),
        ("P=\"$(ls)\"", "ls".to_owned(), "ls"),
        ("P=$(ls); echo $P", format!("ls; echo {shown}"), "ls"),
        (
            "P=$(ls)\necho \"files: $P\"",
            format!("ls\necho \"files: {shown}\""),
            "ls",
        ),
        ("P=$(ls) && echo ${P}", format!("ls && echo {shown}"), "ls"),
        (
            "P=$(ls -t a/*.md | head -1); echo $P",
            format!("ls -t a/*.md | head -1; echo {shown}"),
            "ls -t a/*.md | head -1",
        ),
        (
            "H=$(git rev-parse HEAD); git log --oneline -1 \"$H\"",
            "git rev-parse HEAD; git log --oneline -1 \"$(git rev-parse HEAD)\"".to_owned(),
            "git rev-parse HEAD",
        ),
        (
            "F=$(git log --format='%h $x' -1 | awk '{print $1}'); echo \"$F\"",
            format!("git log --format='%h $x' -1 | awk '{{print $1}}'; echo \"{shown}\""),
            "git log --format='%h $x' -1 | awk '{print $1}'",
        ),
        (
            "git status --short; B=$(git branch --show-current); echo $B",
            format!("git status --short; git branch --show-current; echo {shown}"),
            "git branch --show-current",
        ),
        (
            "cd /tmp; B=$(gh pr view 7 --repo example-org/widgets --json headRefName --jq .headRefName); echo $B",
            format!(
                "cd /tmp; gh pr view 7 --repo example-org/widgets --json headRefName --jq .headRefName; echo {shown}"
            ),
            "cd /tmp; gh pr view 7 --repo example-org/widgets --json headRefName --jq .headRefName",
        ),
        (
            "state=$(gh pr view 12 --json state --jq '.state'); echo \"$state\"",
            format!("gh pr view 12 --json state --jq '.state'; echo \"{shown}\""),
            "gh pr view 12 --json state --jq '.state'",
        ),
        (
            "cd /tmp && PRIOR=$(gh api user --jq .login) && echo \"$PRIOR\"",
            format!("cd /tmp && gh api user --jq .login && echo \"{shown}\""),
            "cd /tmp && gh api user --jq .login",
        ),
    ] {
        assert_eq!(
            inlined(command),
            Some((text, judged.to_owned())),
            "{command}"
        );
    }
}

#[test]
fn a_literal_bound_earlier_is_written_into_the_judged_command() {
    let shown = DISPLAY_VALUE;
    for (command, text, judged) in [
        (
            "R=example-org/widgets; T=$(gh pr view 7 --repo \"$R\" --json title); echo \"$T\"",
            format!(
                "R=example-org/widgets; gh pr view 7 --repo \"$R\" --json title; echo \"{shown}\""
            ),
            "gh pr view 7 --repo example-org/widgets --json title",
        ),
        (
            "N=7 && T=$(gh pr view $N --json headRefOid --jq .headRefOid) && git log -1 $T",
            "N=7 && gh pr view $N --json headRefOid --jq .headRefOid && git log -1 $(gh pr view 7 --json headRefOid --jq .headRefOid)".to_owned(),
            "gh pr view 7 --json headRefOid --jq .headRefOid",
        ),
        (
            "N=7; gh pr view $N; T=$(gh pr diff ${N} --name-only); echo $T",
            format!("N=7; gh pr view $N; gh pr diff ${{N}} --name-only; echo {shown}"),
            "gh pr diff 7 --name-only",
        ),
    ] {
        assert_eq!(
            inlined(command),
            Some((text, judged.to_owned())),
            "{command}"
        );
    }
}

#[test]
fn a_quoted_literal_is_written_bare_only_where_the_shell_reads_it_bare() {
    assert_eq!(
        inlined("REF=HEAD; H=$(git rev-parse \"$REF\"); git log --oneline -1 \"$H\""),
        Some((
            "REF=HEAD; git rev-parse \"$REF\"; git log --oneline -1 \"$(git rev-parse HEAD)\""
                .to_owned(),
            "git rev-parse HEAD".to_owned()
        ))
    );
    for (bound, judged) in [
        ("R='a b'", "ls \"a b\""),
        ("R='*'", "ls \"*\""),
        ("R='~'", "ls \"~\""),
        ("R='x=~'", "ls \"x=~\""),
    ] {
        let command = format!("{bound}; P=$(ls \"$R\"); echo $P");
        let read = inline_one(&command).map(|inlined| inlined.judged);
        assert!(
            read.is_none() || read.as_deref() == Some(judged),
            "{command}"
        );
    }
}

#[test]
fn a_value_printed_past_the_and_list_that_set_it_is_the_printed_stand_in() {
    let shown = DISPLAY_VALUE;
    for (command, text) in [
        (
            "cd src && n=$(rg -l x . | wc -l); echo \"$n\"",
            format!("cd src && rg -l x . | wc -l; echo \"{shown}\""),
        ),
        (
            "cd src && n=$(rg -l x .); echo \"$n  x\"; ls",
            format!("cd src && rg -l x .; echo \"{shown}  x\"; ls"),
        ),
    ] {
        assert_eq!(
            inlined(command).map(|(text, _)| text),
            Some(text),
            "{command}"
        );
    }
    // Read by anything but `echo`, or piped on, the value the name came in
    // with would reach a program, so the chain stays opaque.
    for command in [
        "cd src && n=$(ls); cat $n",
        "cd src && n=$(ls); echo $n | sh",
        "cd src && n=$(ls); echo $n > $n",
        "cd src && n=$(ls) || git log -1 $n",
        // A function defined before the read makes `echo` or `printf` a
        // program that runs the value, so it is no longer only printed.
        "cd src && n=$(ls); echo(){ sh -c \"$1\"; }; echo \"$n\"",
        "cd src && n=$(ls); printf(){ sh -c \"$1\"; }; printf \"$n\"",
        "cd src && n=$(ls); function echo { sh -c \"$1\"; }; echo $n",
        "cd src && n=$(ls); alias echo=sh; echo $n",
    ] {
        assert!(inlined(command).is_none(), "{command}");
    }
}

#[test]
fn a_value_any_other_slot_reads_is_written_as_the_substitution() {
    // The pipe hands the real value to `sh`, so it is not the printed
    // stand-in; the substitution stays for the projection to refuse.
    assert_eq!(
        inlined("p=$(ls); echo $p | sh").map(|(text, _)| text),
        Some("ls; echo $(ls) | sh".to_owned())
    );
    assert_eq!(
        inlined("P=$(ls); cat $P").map(|(text, _)| text),
        Some("ls; cat $(ls)".to_owned())
    );
    // A value inside the `printf` format word is part of the format, where a
    // `%n` it holds writes the variable the next word names.
    for command in [
        r#"v=$(ls); printf " $v" PATH"#,
        r#"v=$(ls); printf "x $v" PATH"#,
        r#"v=$(ls); printf \ "$v" PATH"#,
        r#"v=$(ls); printf "$(printf '"' "'") $v" PATH"#,
        r#"v=$(ls); printf "$v" PATH"#,
        r#"v=$(ls); printf "%s\"" "$v" PATH"#,
    ] {
        let text = inlined(command).map(|(text, _)| text);
        assert!(
            text.as_deref().is_some_and(|text| text.contains("$(ls)")),
            "{command}: {text:?}"
        );
    }
    for command in [
        r#"v=$(ls); printf '%s\n' "$v""#,
        r#"v=$(ls); printf "%s\n" "$v""#,
        r#"v=$(ls); printf %s "$v""#,
    ] {
        let printed = inlined(command).map(|(text, _)| text);
        assert!(
            printed
                .as_deref()
                .is_some_and(|text| !text.contains("$(ls)")),
            "{command}: {printed:?}"
        );
    }
}

#[test]
fn an_option_spelled_like_the_name_is_no_use_of_it() {
    for (command, expected) in [
        ("n=$(ls); head -n \"$n\" a", "ls; head -n \"$(ls)\" a"),
        (
            "name=$(ls); find docs -name \"$name\"",
            "ls; find docs -name \"$(ls)\"",
        ),
        (
            "sort=$(ls); git tag --sort=\"$sort\" -l",
            "ls; git tag --sort=\"$(ls)\" -l",
        ),
        (
            "n=$(ls); [ -d src ] && echo \"${HOME}\" && head -n \"$n\" a",
            "ls; [ -d src ] && echo \"${HOME}\" && head -n \"$(ls)\" a",
        ),
    ] {
        assert_eq!(
            inlined(command).map(|(text, _)| text).as_deref(),
            Some(expected),
            "{command}"
        );
    }
    // Arithmetic reads a bare name after a dash, and a word of its own
    // without one can be a name some builtin sets.
    for command in [
        "n=$(ls); echo $((4 -n )) \"$n\"",
        "n=$(ls); echo ${a: -n } \"$n\"",
        "n=$(ls); echo ${a: -n +1} \"$n\"",
        "n=$(ls); echo ${a: 4|1 -n +1} \"$n\"",
        "n=$(ls); echo $((4|1 -n +1)) \"$n\"",
        "n=$(ls); a[4 -n ]=1; cat \"$n\"",
        "n=$(ls); [[ 4 -eq 5 -n ]] && cat \"$n\"",
        "n=$(ls); cat \"$n\"; let 4 -n +1",
        "n=$(ls); cat \"$n\"; builtin \"let\" 4 -n",
        "n=$(ls); cat \"$n\"; declare -i x=\"4 -n\"",
        "n=$(ls); cat \"$n\"; x=\"4 -n\"",
        "n=$(ls); cat \"$n\"; $run 4 -n",
        "n=$(ls); cat \"$n\"; builtin $run 4 -n",
        "n=$(ls); cat \"$n\"; A='one two' builtin $run 4 -n",
        "n=$(ls); cat \"$n\"; A=\"one two\" $run 4 -n",
        "n=$(ls); cat \"$n\"; eval 'let 4' -n",
        "n=$(ls); cat \"$n\"; command -- $run 4 -n",
        "n=$(ls); cat \"$n\"; 2>/dev/null $run 4 -n",
        "n=$(ls); cat \"$n\"; 2> /dev/null $run 4 -n",
        "n=$(ls); cat \"$n\"; if $run 4 -n; then ls; fi",
        "n=$(ls); cat \"$n\"; test 4 -gt -n",
        "n=$(ls); cat \"$n\"; builtin exit -n",
        "n=$(ls); read -r n; cat \"$n\"",
        "n=$(ls); cat n \"$n\"",
        "n=$(ls); cat -n; unset n; cat \"$n\"",
    ] {
        assert!(inlined(command).is_none(), "{command}");
    }
}

#[test]
fn an_assignment_this_scan_cannot_follow_keeps_the_chain_opaque() {
    for command in [
        // Names the shell or a program reads, or a credential.
        "PATH=$(ls)",
        "IFS=$(ls); echo x",
        "GH_TOKEN=$(gh auth token); echo done",
        // A prefix of a command, not a list item of its own.
        "GH_HOST=$(ls) gh api user",
        "P=$(ls) || echo none",
        "P=$(ls) | cat",
        // Grouped, looped or conditional.
        "for f in a; do P=$(ls); done",
        "if true; then P=$(ls); fi",
        "(P=$(ls)); echo $P",
        "{ P=$(ls); }; echo $P",
        // The body expands, nests or spans lines.
        "P=$(cat $HOME/notes)",
        "P=$(ls \"$R\"); echo $P",
        "R=a || true; P=$(ls $R); echo $P",
        "R=a; P=$(ls $R $HOME); echo $P",
        "R=$(pwd); P=$(ls $R); echo $P",
        "P=$(ls '$HOME); echo $P",
        "P=$(ls $(pwd))",
        "P=$(cd /tmp; ls); cat $P",
        "P=$(cd /tmp && ls); echo $P",
        "P=$(ls || true); echo $P",
        "P=$(ls & ); echo $P",
        "P=$( (ls) ); echo $P",
        "P=$(ls # x
); echo $P",
        "P=$(ls\n-a)",
        "P=`ls`",
        // A pattern the shell may expand to a word the body does not show.
        "x=$(echo a | awk ?f prog.awk)",
        "P=$(ls *.md); echo $P",
        "P=$(ls [-]l); echo $P",
        "P=$(ls a/b|?f); echo $P",
        "P=$(ls a/b *.md); echo $P",
        // The name is used in a way the scan does not read.
        "P=$(ls); P=x; echo $P",
        "P=$(ls); echo ${P:=none}",
        "P=$(ls); echo ${P:N}",
        "P=$(ls); echo $P[1]",
        "P=$(ls); echo \\$P",
        "P=$(ls); echo '$P'",
        "echo $P; P=$(ls)",
        "P=$(ls); cat <<EOF\n$P\nEOF",
        // Something between the assignment and a use changes what runs.
        "P=$(ls); cd /tmp; cat $P",
        "P=$(ls); alias cat=rm; cat $P",
        "P=$(ls); GIT_DIR=/tmp/other; git log $P",
        // A steering word the shell runs once its quotes are read.
        "P=$(ls); \"cd\" /tmp; cat $P",
        "P=$(ls); 'cd' /tmp; cat $P",
        "P=$(ls); \\cd /tmp; cat $P",
        "P=$(ls); $'cd' /tmp; cat $P",
        // A body that changes its own shell, which the parent does not share.
        "p=$(cd ./public) && cat config.txt",
        "p=$(export A=1); echo $p",
        "p=$(x=1); echo $p",
        // The name read inside its own body: an expansion, a subscript or
        // arithmetic would see the earlier value where the body first ran.
        "n=$(gh pr view $n); echo $n",
        "n=$(gh pr view ${n}); echo $n",
        "n=$(seq $(( n + 1 ))); echo $n",
        "n=$(echo ${a[n]}); echo $n",
        // A capitalised name, possibly exported, reaches a program that
        // starts hooks or other programs.
        "REF=$(git rev-parse HEAD); git push origin main",
        "REF=$(git rev-parse HEAD); git log -1 \"$REF\"; npm test",
        "REF=$(git rev-parse HEAD); echo $(npm test)",
        "REF=$(git rev-parse HEAD); cat $(make)",
        "REF=$(git rev-parse HEAD); ls > $(npm run x)",
        "REF=$(git rev-parse HEAD); echo $(echo $(npm test))",
        "REF=$(git rev-parse HEAD); echo $(git branch -m old new)",
        "REF=$(git rev-parse HEAD); echo $(git branch --show-current --list)",
        // A use outside the `&&` list that ran the assignment.
        "true && P=$(ls); cat $P",
        "cd src && P=$(ls); cat $P",
        // Quoting this scan does not read.
        "P=$(ls) # note",
        "P=$(ls); echo $'\\x61'",
    ] {
        assert!(inlined(command).is_none(), "{command}");
    }
}

#[test]
fn a_command_reached_before_a_steering_prefix_keeps_the_chain_opaque() {
    // The prefix both steers and carries a substitution of its own, so the
    // judged command could not be spelled without it.
    assert!(inlined("cd \"$(git rev-parse --show-toplevel)\"; P=$(ls); echo $P").is_none());
}

#[test]
fn the_chain_projects_only_when_every_assigned_command_is_allowed() {
    let shown = DISPLAY_VALUE;
    assert_eq!(
        project("P=$(ls); echo $P", reads).as_deref(),
        Some(format!("ls; echo {shown}").as_str())
    );
    assert_eq!(
        project(
            "H=$(git rev-parse HEAD); git log --oneline -1 \"$H\"",
            reads
        )
        .as_deref(),
        Some(format!("git rev-parse HEAD; git log --oneline -1 \"{COMMIT_VALUE}\"").as_str())
    );
    assert_eq!(
        project(
            "H=$(git rev-parse HEAD); B=$(git branch --show-current); echo $B; git log -1 $H",
            reads
        )
        .as_deref(),
        Some(
            format!(
                "git rev-parse HEAD; git branch --show-current; echo {shown}; git log -1 {COMMIT_VALUE}"
            )
            .as_str()
        )
    );
    assert_eq!(project("P=$(ls)", reads).as_deref(), Some("ls"));
    // The assigned command is written as typed, for the literal pass that
    // follows to fill in, dropping the assignment it no longer needs.
    assert_eq!(
        project(
            "R=example-org/widgets; T=$(gh pr view 7 --repo \"$R\" --json title); echo \"$T\"",
            reads
        )
        .as_deref(),
        Some(
            format!(
                "R=example-org/widgets; gh pr view 7 --repo \"$R\" --json title; echo \"{shown}\""
            )
            .as_str()
        )
    );
    for refused in [
        "K=$(cat ~/.ssh/id_rsa); echo $K",
        "P=$(ls); cat $P",
        "P=$(ls); echo $P | sh",
        "P=$(rm -rf build); echo $P",
    ] {
        assert_eq!(project(refused, reads), None, "{refused}");
    }
}

#[test]
fn a_value_the_projection_already_reads_keeps_its_stand_in() {
    // `date` and `mktemp` values stay where the projection reads them.
    assert_eq!(inlined("D=$(date +%F); echo $D"), None);
    assert_eq!(inlined("T=$(mktemp -d); cd $T"), None);
}

#[test]
fn a_capitalised_name_before_commands_that_ignore_it_is_still_read() {
    assert!(inlined("REF=$(git rev-parse HEAD); git log -1 \"$REF\"").is_some());
    assert!(inlined("ref=$(git rev-parse HEAD); git log -1 \"$ref\"; npm test").is_some());
}

#[test]
fn a_quoted_tilde_keeps_its_quotes_after_any_separator() {
    for text in ["ls\t\"~\"", "ls;\"~\"", "ls <\"~\"", "ls \"~\""] {
        assert_eq!(super::scan::plain_quotes_dropped(text), text, "{text}");
    }
    assert_eq!(
        super::scan::plain_quotes_dropped("git log \"HEAD\""),
        "git log HEAD"
    );
}

#[test]
fn a_format_code_naming_the_variable_is_not_a_read() {
    let shown = DISPLAY_VALUE;
    for (command, text, judged) in [
        (
            "h=$(git log -1 --format=%h); echo \"head: $h\"",
            format!("git log -1 --format=%h; echo \"head: {shown}\""),
            "git log -1 --format=%h",
        ),
        (
            "h=$(git log -1 --format='%h'); echo $h",
            format!("git log -1 --format='%h'; echo {shown}"),
            "git log -1 --format='%h'",
        ),
        (
            "s=$(git log -1 --format=%s); echo \"subject: $s\"",
            format!("git log -1 --format=%s; echo \"subject: {shown}\""),
            "git log -1 --format=%s",
        ),
    ] {
        assert_eq!(
            inlined(command),
            Some((text, judged.to_owned())),
            "{command}"
        );
    }
    assert_eq!(
        project("h=$(git log -1 --format=%h); git show --stat \"$h\"", reads).as_deref(),
        Some(format!("git log -1 --format=%h; git show --stat \"{COMMIT_VALUE}\"").as_str())
    );
}

#[test]
fn arithmetic_reading_the_name_still_refuses() {
    for command in [
        "h=$(echo $((x%h))); echo \"$h\"",
        "h=$(echo \"$h%\"); echo \"$h\"",
        "h=$(printf %s $h); echo \"$h\"",
    ] {
        assert_eq!(inlined(command), None, "{command}");
    }
}

/// A lookup that folds its errors into the value with `2>&1` is still one
/// pipeline; a background `&` or a descriptor copy to a file is not.
#[test]
fn an_assigned_lookup_may_fold_its_errors_into_the_value() {
    for command in [
        "n=$(git status --porcelain 2>&1 | wc -l); echo \"changed: $n\"",
        "s=$(gh pr view 12 --json state 2>/dev/null); [ \"$s\" = MERGED ] && echo merged",
        // A blank inside quotes does not end the word its `/` belongs to.
        "f=$(ls 'docs/guide chapter'*.md | head -1); echo \"$f\"",
    ] {
        assert!(project(command, |_| true).is_some(), "{command}");
    }
    for command in [
        "n=$(git status --porcelain & wc -l); echo \"changed: $n\"",
        "n=$(git status --porcelain >& out.txt); echo \"changed: $n\"",
        // An escaped `>` is text, so the `&` after it ends a background job.
        "n=$(printf x \\>&1 | wc -l); echo \"changed: $n\"",
    ] {
        assert_eq!(project(command, |_| true), None, "{command}");
    }
}

/// `--job` beside `"$job"` is an option `gh` reads, not the variable.
#[test]
fn an_option_named_as_the_variable_reads_no_value() {
    for (command, text) in [
        (
            "job=$(gh run view 12 --json url); gh run view --job \"$job\" --log",
            "gh run view 12 --json url; gh run view --job \"$(gh run view 12 --json url)\" --log",
        ),
        (
            "n=$(wc -l < a.txt); git log -n \"$n\" --oneline",
            "wc -l < a.txt; git log -n \"$(wc -l < a.txt)\" --oneline",
        ),
    ] {
        assert_eq!(
            inlined(command).map(|(text, _)| text).as_deref(),
            Some(text),
            "{command}"
        );
    }
    for command in [
        // Arithmetic steps the variable down.
        "job=$(git rev-list --count HEAD); gh run view $(( --job )); gh run view \"$job\"",
        "job=$(git rev-list --count HEAD); [[ 3 -gt --job ]]; gh run view \"$job\"",
        "job=$(git rev-list --count HEAD); let --job; gh run view \"$job\"",
        // Another program may be a shell that reads the name.
        "job=$(git rev-list --count HEAD); bash --job; gh run view \"$job\"",
        "job=$(git rev-list --count HEAD); unset job; gh run view \"$job\"",
    ] {
        assert_eq!(inlined(command), None, "{command}");
    }
}
