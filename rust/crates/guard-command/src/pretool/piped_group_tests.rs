use super::{filter_tail, split};

#[test]
fn a_leading_group_piped_into_filters_splits_into_its_list_and_filters() {
    assert_eq!(
        split("{ echo a; echo b; } | head -100"),
        Some(("echo a; echo b".to_owned(), "head -100".to_owned()))
    );
    assert_eq!(
        split("{ rg -l x a.ts; rg -l x b.ts; } | sort | uniq -c"),
        Some((
            "rg -l x a.ts; rg -l x b.ts".to_owned(),
            "sort | uniq -c".to_owned()
        ))
    );
    assert_eq!(
        split("{ echo a; } | jq -r '.a | .b'"),
        Some(("echo a".to_owned(), "jq -r '.a | .b'".to_owned()))
    );
}

#[test]
fn a_leading_subshell_and_joined_error_output_split_the_same_way() {
    for (command, body, filters) in [
        ("(cd docs && ls) | head", "cd docs && ls", "head"),
        ("( echo a; echo b ) | sort", "echo a; echo b", "sort"),
        ("(cd docs && ls) 2>&1 | tail -3", "cd docs && ls", "tail -3"),
        ("(echo a; echo b) |& head", "echo a; echo b", "head"),
        ("{ echo a; echo b; } 2>&1 | head", "echo a; echo b", "head"),
        ("{ echo a; } 2>/dev/null | wc -l", "echo a", "wc -l"),
        ("{ echo a; } 2> /dev/null | wc -l", "echo a", "wc -l"),
    ] {
        assert_eq!(
            split(command),
            Some((body.to_owned(), filters.to_owned())),
            "{command}"
        );
    }
    for command in [
        "(cd docs && ls) | sh",
        "(cd docs && ls) 2>&1 | xargs rm",
        "(cd docs && ls) | tee out.txt",
        "(cd docs && ls) | head; rm -rf build",
        "(cd docs && ls) | head\nrm -rf build",
        "(cd docs && ls) || head",
        "(cd docs && ls) & | head",
        "(echo \"$(cat a)\") | head",
        "(ls (a)) | head",
        "() | head",
        "((1)) | head",
        "echo x; (ls) | head",
        "{ echo a; } 2>err.txt | head",
        "{ echo a; } 2>/dev/nullx | head",
        "{ echo a; } >&2 | head",
        "{ echo a; }2>&1 | head",
        "{ echo a; } |& sh",
        "{ echo a; } | & head",
    ] {
        assert_eq!(split(command), None, "{command}");
    }
}

#[test]
fn a_consumer_that_runs_or_opens_its_input_keeps_the_group_whole() {
    for command in [
        "{ ls docs; ls src; } | xargs cat",
        "{ echo a; echo b; } | sh",
        "{ echo a; echo b; } | while read l; do cat \"$l\"; done",
        "{ echo a; echo b; } | head > out.txt",
        "{ echo a; echo b; } | head; rm -rf build",
        "{ echo a; echo b; } || head",
        "{ echo a; echo b; } | head | $PAGER",
        "{ echo a; echo b; } | grep \"$(cat ~/.ssh/id_rsa)\"",
        "{ echo a; echo b; } | tee out.txt",
        "{ echo a; echo b; } | head &",
    ] {
        assert_eq!(split(command), None, "{command}");
    }
}

#[test]
fn only_a_group_that_opens_the_command_is_read() {
    for command in [
        "cd web && { echo a; echo b; } | head",
        "{ echo a; echo b } | head",
        "{echo a; echo b; } | head",
        "{ echo a; echo b; }",
        "{ echo a; } | head; { echo b; } | head",
    ] {
        assert_eq!(split(command), None, "{command}");
    }
}

#[test]
fn a_loop_tail_is_read_only_as_a_pipe_into_filters() {
    assert_eq!(filter_tail(" | head -100"), Some("head -100".to_owned()));
    assert_eq!(
        filter_tail(" | sort | uniq -c"),
        Some("sort | uniq -c".to_owned())
    );
    assert_eq!(
        filter_tail(" | awk '{print $1}'"),
        Some("awk '{print $1}'".to_owned())
    );
    assert_eq!(
        filter_tail(" | sed -n 's/a/b/p' | sort"),
        Some("sed -n 's/a/b/p' | sort".to_owned())
    );
    assert_eq!(filter_tail(" 2>&1 | head -9"), Some("head -9".to_owned()));
    for tail in [
        "",
        " 2>&1",
        " 2>&1 | sh",
        " 2>log | head",
        " > out",
        " || echo x",
        " | xargs rm",
        " | head > out",
        " | awk \"{print $1}\"",
        " | gawk '{print}'",
    ] {
        assert_eq!(filter_tail(tail), None, "{tail:?}");
    }
}

#[test]
fn the_filters_stay_in_the_model_extension_controls_read() {
    let root = env!("CARGO_MANIFEST_DIR");
    let request = super::super::CommandModelRequestV1 {
        command: "{ echo a; echo b; } | sort".to_owned(),
        dialect: "posix".to_owned(),
        transport: "shell_string".to_owned(),
        extraction_provenance: "guard-shell".to_owned(),
    };
    let decision =
        super::super::evaluate_pre_tool_with_context(&request, Some(root), Some(root)).unwrap();
    assert_eq!(decision.minimum_action, "allow");
    let executables: Vec<_> = decision
        .command_model
        .segments
        .iter()
        .filter_map(|segment| segment.executable.as_deref())
        .collect();
    assert!(executables.contains(&"sort"), "{executables:?}");
    assert!(executables.contains(&"echo"), "{executables:?}");
    assert!(!executables.contains(&"printf"), "{executables:?}");
}

#[test]
fn a_piped_subshell_or_loop_is_allowed_only_when_its_list_is() {
    let root = env!("CARGO_MANIFEST_DIR");
    let action = |command: &str| {
        let request = super::super::CommandModelRequestV1 {
            command: command.to_owned(),
            dialect: "posix".to_owned(),
            transport: "shell_string".to_owned(),
            extraction_provenance: "guard-shell".to_owned(),
        };
        super::super::evaluate_pre_tool_with_context(&request, Some(root), Some(root))
            .unwrap()
            .minimum_action
    };
    for command in [
        "(ls src; ls) | head",
        "(ls src; ls) 2>&1 | head",
        "for f in a b; do echo $f; done 2>&1 | head -9",
        "for f in a b; do echo $f; done 2>/dev/null | sort -u",
        "for f in a b; do echo $f; done |& head",
    ] {
        assert_eq!(action(command), "allow", "{command}");
    }
    for command in [
        "(ls src; rm -rf ../../data) | head",
        "(ls src; ./rig deploy) 2>&1 | head",
        "for f in a b; do ./rig $f; done 2>&1 | head",
        "for f in a b; do echo $f; done 2>&1 | sh",
        "(ls src; ls) | head -1 > ~/.zshrc",
    ] {
        assert_ne!(action(command), "allow", "{command}");
    }
}
