use super::super::inline_one;

fn read(command: &str) -> Option<String> {
    inline_one(command).map(|inlined| inlined.text)
}

#[test]
fn a_filter_over_kept_output_reads_the_command_it_came_from() {
    for (command, expected) in [
        (
            "o=$(git status --short); n=$(echo \"$o\" | grep -c src); echo \"$n\"",
            "git status --short; n=$(git status --short | grep -c src); echo \"$n\"",
        ),
        (
            "o=$(cat out.log)\nn=$(printf '%s\\n' \"${o}\" | grep -o ok | wc -l)\necho \"$n\"",
            "cat out.log\nn=$(cat out.log | grep -o ok | wc -l)\necho \"$n\"",
        ),
        (
            "s=$(cat out.log); n=$(printf '%s' \"$s\" | wc -l); echo \"$n\"",
            "cat out.log; n=$(cat out.log | wc -l); echo \"$n\"",
        ),
        (
            "o=$(cat out.log); echo \"$(echo \"$o\" | tail -1)\"",
            "cat out.log; echo \"$(cat out.log | tail -1)\"",
        ),
    ] {
        assert_eq!(read(command).as_deref(), Some(expected), "{command}");
    }
}

#[test]
fn a_substitution_that_does_more_than_filter_stays_unread() {
    for later in [
        "echo \"$o\"",
        "echo \"$o\" | sh",
        "echo \"$o\" | xargs cat",
        "echo \"$o\" | grep x | bash",
        "echo \"$o\" | tee notes.txt",
        "echo \"$o\" | grep \"$o\"",
        "echo \"$o\" | grep \"$x\"",
        "echo \"$o\" | grep x; rm notes.txt",
        "echo \"$o\" || grep x a.txt",
        "echo \"$o\" |",
        "echo $o | grep x",
        "echo -n \"$o\" | grep x",
        "cat \"$o\" | grep x",
        "[ o -gt 1 ] && echo yes",
    ] {
        let command = format!("o=$(cat out.log); n=$({later}); echo \"$n\"");
        assert_eq!(read(&command), None, "{command}");
    }
    // Past the `&&` list the name may hold an older value.
    assert_eq!(
        read("cd src && o=$(cat out.log); n=$(echo \"$o\" | wc -l); echo \"$n\""),
        None
    );
}
