use super::super::project;

fn inner(raw: &str) -> Vec<String> {
    project(raw).expect(raw).inner
}

#[test]
fn the_assignments_before_the_command_come_with_the_inner_command() {
    for (raw, bodies) in [
        (
            "a=$(cat README.md); diff <(printf '%s\\n' \"$a\") README.md",
            vec!["a=$(cat README.md); printf '%s\\n' \"$a\""],
        ),
        (
            "a=\"$(ls | sort)\" && diff <(echo \"${a}\") README.md",
            vec!["a=\"$(ls | sort)\" && echo \"${a}\""],
        ),
        (
            "f=README.md\na=$(cat \"$f\")\ndiff <(echo \"$a\") \"$f\"",
            vec!["f=README.md\na=$(cat \"$f\")\necho \"$a\""],
        ),
        (
            "a=$(ls); b=$(sort x.txt); diff <(echo \"$a\") <(echo \"$b\")",
            vec![
                "a=$(ls); b=$(sort x.txt); echo \"$a\"",
                "a=$(ls); b=$(sort x.txt); echo \"$b\"",
            ],
        ),
        // Directly before the command, so the earlier value does not matter.
        (
            "a=$(ls); echo \"$a\"; a=$(sort x.txt); diff <(echo \"$a\") x.txt",
            vec!["a=$(sort x.txt); echo \"$a\""],
        ),
        // Steps between leave a name set once as it was.
        (
            "a=$(ls); echo start; diff <(echo \"$a\") x.txt",
            vec!["a=$(ls); echo \"$a\""],
        ),
        // Nothing to carry: the body expands no name.
        ("a=$(ls); diff <(sort y.txt) x.txt", vec!["sort y.txt"]),
        ("a=$(ls); diff <(echo '$a') x.txt", vec!["echo '$a'"]),
    ] {
        assert_eq!(inner(raw), bodies, "{raw}");
    }
}

#[test]
fn a_name_the_text_may_set_otherwise_is_left_unset() {
    for step in [
        "a=$(cat y.txt) || true",
        "a=$(cat y.txt) &",
        "a=x ls",
        "a+=more",
        "read a",
        "read -ra a",
        "read -raa",
        "printf -v a '%s' x",
        "printf -va '%s' x",
        "unset a",
        "for a in x y; do echo; done",
        "echo \"${a:=x}\"",
        "(( a = 1 ))",
        "export a=x",
    ] {
        let raw = format!("a=$(ls); {step}; diff <(echo \"$a\") x.txt");
        if let Some(found) = project(&raw) {
            assert_eq!(found.inner, ["echo \"$a\""], "{raw}");
        }
    }
    for raw in [
        "diff <(echo \"$a\") x.txt",
        "b=$(ls); diff <(echo \"$a\") x.txt",
        "true && a=$(ls); diff <(echo \"$a\") x.txt",
        "ls | a=$(sort); diff <(echo \"$a\") x.txt",
        "false && a=$(ls) && echo; diff <(echo \"$a\") x.txt",
        // The second value is set only when the first command succeeds.
        "a=$(ls) && b=$(sort y.txt); diff <(echo \"$b\") x.txt",
        "a=$(ls); diff <(echo \"${a%x}$a\") x.txt",
    ] {
        assert_eq!(inner(raw).len(), 1, "{raw}");
        assert!(!inner(raw)[0].contains("=$("), "{raw}");
    }
}

#[test]
fn joined_steps_and_a_merged_stream_are_read_but_a_job_is_not() {
    assert_eq!(
        inner("diff <(cd docs && ls) <(sort x.txt 2>&1)"),
        ["cd docs && ls", "sort x.txt 2>&1"]
    );
    for raw in [
        "diff <(sort a.txt &) b.txt",
        "diff <(sort a.txt & ls) b.txt",
        "diff <(sort a.txt \\>& ls) b.txt",
        "diff <(sort a.txt '>'& ls) b.txt",
        "diff <(sort a.txt 2>&1 &) b.txt",
        "diff <(ls && sort a.txt &) b.txt",
        "diff <(sort a.txt &> b.txt) b.txt",
    ] {
        assert!(project(raw).is_none(), "{raw}");
    }
}
