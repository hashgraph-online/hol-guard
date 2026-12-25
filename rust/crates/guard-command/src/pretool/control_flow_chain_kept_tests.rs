use super::super::spliced_loops;
use super::masked;

#[test]
fn a_kept_output_is_stepped_over_and_every_offset_stays() {
    let text = "b=$(git rev-parse HEAD); c=\"$(git branch)\"\nfor f in a; do echo $f; done";
    let (out, names) = masked(text);
    assert_eq!(out.len(), text.len());
    assert!(!out.contains("$("), "{out}");
    assert!(out.ends_with("for f in a; do echo $f; done"));
    let names: Vec<_> = names.iter().map(|(_, name)| name.as_str()).collect();
    assert_eq!(names, ["b", "c"]);
}

#[test]
fn a_loop_reads_what_the_list_kept_before_it() {
    assert_eq!(
        spliced_loops(
            "b=$(git rev-parse HEAD); for f in a.md b.md; do git log -1 $b -- $f; done; echo ok",
            None,
        )
        .as_deref(),
        Some("b=$(git rev-parse HEAD); git log -1 $b -- a.md; git log -1 $b -- b.md ; echo ok"),
    );
}

#[test]
fn a_literal_beside_a_kept_output_is_still_written_into_the_loop() {
    for command in [
        "d=docs; b=$(git rev-parse HEAD); for f in $d/a.md; do git log -1 $b -- $f; done",
        "d=docs; b=$(git rev-parse HEAD) && for f in $d/a.md; do git log -1 $b -- $f; done",
        "d=docs\nb=$(git rev-parse HEAD)\nfor f in $d/a.md; do git log -1 $b -- $f; done",
        "false || b=$(git rev-parse HEAD); for f in docs/a.md; do git log -1 $b -- $f; done",
        "b=$(git rev-parse HEAD) || exit; for f in docs/a.md; do git log -1 $b -- $f; done",
    ] {
        let list = spliced_loops(command, None);
        assert!(
            list.as_deref()
                .is_some_and(|list| list.contains("git log -1 $b -- docs/a.md")),
            "{command}: {list:?}"
        );
    }
}

#[test]
fn a_literal_the_shell_no_longer_holds_is_not_written_in() {
    for command in [
        "d=docs; d=$(git branch); for f in $d/a.md; do git log -1 -- $f; done",
        "d=docs & for f in $d/a.md; do git log -1 -- $f; done",
        "d=docs &\nfor f in $d/a.md; do git log -1 -- $f; done",
        "b=$(git branch) && d=docs; for f in $d/a.md; do echo $f; done",
        "b=$(git branch) &&\nd=docs\nfor f in $d/a.md; do echo $f; done",
        "echo a | b=$(git branch); for f in a.md; do echo $b $f; done",
    ] {
        assert_eq!(spliced_loops(command, None), None, "{command}");
    }
}

#[test]
fn a_kept_output_another_reader_could_mistake_keeps_the_loop_closed() {
    for command in [
        // The loop binds the same name, so a read after it is not the output.
        "f=$(git branch); for f in a b; do echo $f; done; echo $f",
        // Only part of the value, a command's own environment, or a name the
        // shell reads for itself.
        "b=x$(git branch); for f in a b; do echo $b $f; done",
        "b=$(git branch)x; for f in a b; do echo $b $f; done",
        "b=$(git branch) make; for f in a b; do echo $b $f; done",
        "path=$(git branch); for f in a b; do echo $path $f; done",
        "PATH=$(git branch); for f in a b; do echo $PATH $f; done",
        // The value is run, handed to a program that is not read here, or
        // never kept.
        "b=$(cat list); for f in a b; do $b $f; done",
        "b=$(cat list); for f in a b; do node $b $f; done",
        "b=$(cat list); for f in a b; do node -e 'console.log(1)' $f; done",
        "b=$(cat list); for f in a b; do cat $f | bash; done",
        "echo $(git branch); for f in a b; do echo $f; done",
        "b=$(git branch) & for f in a b; do echo $b $f; done",
        "b=$(git branch); for f in a b; do echo $c $f; done",
    ] {
        assert_eq!(spliced_loops(command, None), None, "{command}");
    }
}
