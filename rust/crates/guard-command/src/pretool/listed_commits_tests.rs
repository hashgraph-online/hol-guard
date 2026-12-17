use super::{written_out, FIRST, SECOND};

fn expect(command: &str, text: &str) {
    let text = text.replace("H1", FIRST).replace("H2", SECOND);
    assert_eq!(
        written_out(command).as_deref(),
        Some(text.as_str()),
        "{command}"
    );
}

#[test]
fn a_loop_over_listed_commits_runs_over_two_hashes() {
    expect(
        "for c in $(git log --format=%h -3); do git show --stat $c; done",
        "git log --format=%h -3; for c in H1 H2; do git show --stat $c; done",
    );
    expect(
        "cd app && for c in $(git rev-list main..HEAD)\ndo echo \"== $c\"; git log -1 \"$c\" | head -3; done | head -40",
        "cd app && git rev-list main..HEAD && for c in H1 H2; do echo \"== $c\"; git log -1 \"$c\" | head -3; done | head -40",
    );
    expect(
        "git log --format=%h -3 | while IFS= read -r c; do git diff-tree --name-only -r ${c}; done",
        "git log --format=%h -3; for c in H1 H2; do git diff-tree --name-only -r ${c}; done",
    );
    expect(
        "for c in $(git rev-list HEAD | head -3); do n=$(git show --stat $c | wc -l); echo \"$c $n\"; done",
        "git rev-list HEAD | head -3; for c in H1 H2; do n=$(git show --stat $c | wc -l); echo \"$c $n\"; done",
    );
    expect(
        "for t in $(git tag -l 'v1.*' --sort=-creatordate | head -5); do git log -1 --format=%ci $t; done",
        "git tag -l 'v1.*' --sort=-creatordate | head -5; for t in v1.0 v1.1; do git log -1 --format=%ci $t; done",
    );
}

#[test]
fn an_xargs_run_over_listed_commits_is_written_out() {
    expect(
        "git log --format=%h -3 | xargs git show --stat --format=%s",
        "git log --format=%h -3; git show --stat --format=%s; git show --stat --format=%s H1 H2",
    );
    expect(
        "git log --format=%h -3 | xargs -n1 git show --stat | head -20",
        "git log --format=%h -3; git show --stat; git show --stat H1 | head -20",
    );
    expect(
        "git rev-list main..HEAD | xargs -I{} git log -1 {}^ | head -20",
        "git rev-list main..HEAD; git log -1 H1^ | head -20",
    );
}

#[test]
fn a_hash_read_as_anything_but_a_revision_is_refused() {
    for body in [
        "cat $c",
        "rm -rf $c",
        "cat docs/$c",
        "git show HEAD:$c",
        "git show -O$c",
        "git show -O $c",
        "git show --output=$c",
        "git show --output $c",
        "git log -- $c",
        "git diff --no-index $c a",
        "git -C $c log",
        "git show ./..$c",
        "git show $c/a",
        "git show $c$c",
        "git show ${c:-a}",
        "git show ${c%a}",
        "git checkout $c",
        "git reset --hard $c",
        "git show $c > $c",
        "git show < $c",
        "x=$c; git show $x",
        "cat $(echo $c)",
        "echo $c | xargs cat",
        "$c",
        "env git show $c",
        "bash -c \"git show $c\"",
    ] {
        for command in [
            format!("for c in $(git log --format=%h -3); do {body}; done"),
            format!("git log --format=%h -3 | while read -r c; do {body}; done"),
        ] {
            assert_eq!(written_out(&command), None, "{command}");
        }
    }
    for run in [
        "cat",
        "rm -f",
        "git show --output",
        "git log --",
        "git checkout",
        "sh -c 'git show'",
        "git -C",
        "-P4 git show",
        "-n2 git show",
        "-a names git show",
        "-I{} git show HEAD:{}",
        "-I{} git show '{}'",
        "-I{} git show",
    ] {
        let command = format!("git log --format=%h -3 | xargs {run}");
        assert_eq!(written_out(&command), None, "{command}");
    }
}

#[test]
fn a_body_that_changes_between_passes_is_refused() {
    for body in [
        "cd ..; git show $c",
        "pushd ..; git show $c",
        "export A=$c; git show $c",
        "git show $c; set -- $c",
        "n=$n/..; git show $c; cat $n",
        "cat $n; n=$(git show $c)",
        "c=a; git show $c",
        "eval git show $c",
        "IFS=/; git show $c",
        // The program a prefix, a quote or a variable names moves the shell.
        "command cd ..; git show $c",
        "builtin cd ..; git show $c",
        "time cd ..; git show $c",
        "command -- cd ..; git show $c",
        "noglob cd ..; git show $c",
        "chdir ..; git show $c",
        "c\"\"d ..; git show $c",
        "\"cd\" ..; git show $c",
        "'c'd ..; git show $c",
        "$m ..; git show $c",
        "${m} ..; git show $c",
        "$(echo cd) ..; git show $c",
        "function f { cd ..; }; f; git show $c",
        "f() { cd ..; }; f; git show $c",
        "let n=n+1; git show $c",
        "((n++)); git show $c",
        "mapfile n; git show $c",
        "printf -v n a$n; git show $c",
        "printf \"-vn\" a$n; git show $c",
        "printf -\"\"v n a$n; git show $c",
        "[[ n++ -eq 0 ]]; git show $c",
        "echo $[n++]; git show $c",
    ] {
        let command = format!("for c in $(git log --format=%h -3); do {body}; done");
        assert_eq!(written_out(&command), None, "{command}");
    }
}

#[test]
fn text_this_does_not_read_is_refused() {
    for command in [
        "for c in $(git log --oneline -3); do git show $c; done",
        "for c in $(git ls-files); do git show $c; done",
        "for c in $(git log --format=%h -3) a; do git show $c; done",
        "for c in a $(git log --format=%h -3); do git show $c; done",
        "for PATH in $(git log --format=%h -3); do git show $PATH; done",
        "for t in $(git tag -l '*'); do git show $t; done",
        "for t in $(git tag -l '-*'); do git show $t; done",
        "for t in $(git tag); do git show $t; done",
        "echo $c; for c in $(git log --format=%h -3); do git show $c; done",
        "true || for c in $(git log --format=%h -3); do git show $c; done",
        "ls | git log --format=%h -3 | while read c; do git show $c; done",
        "git log --format=%h -3 | while read a b; do git show $a; done",
        "git log --format=%h -3 | while read -d x c; do git show $c; done",
        "git log --format=%h -3 | while read -r c; do git show $c; done < /tmp/a",
        "git log --format=%h -3 | while read -r c; do echo done; git show $c; done < /tmp/a",
        "git log --format=%h -3 | while read -r c; do git show $c; done 2>&1 < /tmp/a",
        "git log --format=%h -3 | while read -r c; do git show $c; done < <(echo --output=/tmp/a)",
        "git log --format=%h -3 | xargs git show --stat < /tmp/a",
        "git log --format=%h -3 | xargs git show --stat < <(echo --output=/tmp/a)",
        "git log --format=%h -3 | xargs -I{} -L1 git show",
        "git log --format=%h -3 | xargs -L1 -I{} git show",
        "for c in $(git log --format=%h -3); do git show $c; done <<EOF\na\nEOF",
        "for c in $(git log --format=%h -3); do git show `id`; done",
        // A quote in a comment does not hide the commands after it.
        "for c in $(git log --format=%h -3); do git show $c # '\ncat $c # '\ndone",
        "git log --format=%h -3 | while read c; do git show $c # '\ncat $c # '\ndone",
        "for c in $(git log --format=%h -3); do git show $c;# '\ncd .. # '\ndone",
        "git log --format=%h -3",
        "echo xargs git show",
        "",
    ] {
        assert_eq!(written_out(command), None, "{command}");
    }
}
