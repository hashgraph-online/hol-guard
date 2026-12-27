use super::super::super::super::project;
use super::super::super::{display::DISPLAY_VALUE, inline_one};

fn read_out(command: &str) -> Option<String> {
    inline_one(command).map(|inlined| inlined.text)
}

/// A label that repeats the name is the most common way to print a value.
#[test]
fn a_printed_label_that_repeats_the_name_is_no_use_of_it() {
    let shown = DISPLAY_VALUE;
    for (command, text) in [
        ("n=$(ls); echo \"n=$n\"", format!("ls; echo \"n={shown}\"")),
        ("n=$(ls); echo n=$n", format!("ls; echo n={shown}")),
        (
            "n=$(ls); echo \"n: $n\"",
            format!("ls; echo \"n: {shown}\""),
        ),
        (
            "n=$(ls); echo \"[n] $n\"",
            format!("ls; echo \"[n] {shown}\""),
        ),
        (
            "echo n; n=$(ls); echo \"$n\"",
            format!("echo n; ls; echo \"{shown}\""),
        ),
        (
            "n=$(ls); if echo n; then echo \"$n\"; fi",
            format!("ls; if echo n; then echo \"{shown}\"; fi"),
        ),
        (
            "n=$(ls); printf 'n=%s\\n' \"$n\"",
            format!("ls; printf 'n=%s\\n' \"{shown}\""),
        ),
        (
            "n=$(ls); printf '%s=%s\\n' n \"$n\"",
            format!("ls; printf '%s=%s\\n' n \"{shown}\""),
        ),
        (
            "n=$(ls); printf '%s\\n' a\\ b n \"$n\"",
            // The print reader follows no escaped operand, so the lookup stays.
            "ls; printf '%s\\n' a\\ b n \"$(ls)\"".to_owned(),
        ),
        (
            "n=$(ls); printf 'n\\n'; echo \"$n\"",
            format!("ls; printf 'n\\n'; echo \"{shown}\""),
        ),
        (
            "n=$(ls); jq '.[0].a' a.json; echo \"n=$n\"",
            format!("ls; jq '.[0].a' a.json; echo \"n={shown}\""),
        ),
    ] {
        assert_eq!(read_out(command), Some(text), "{command}");
    }
    assert!(project("sha=$(git rev-parse HEAD); echo \"sha=$sha\"", |_| true).is_some());
    assert!(project("n=$(wc -l < a.txt); echo \"n=$n\"", |_| true).is_some());
    assert!(project("n=$(ls a | wc -l); echo 'n='\"$n\"", |_| true).is_some());
}

#[test]
fn a_print_that_could_set_or_step_the_name_still_refuses() {
    for command in [
        "n=$(ls); printf -v n x; cat \"$n\"",
        "n=$(ls); printf \"-v\" n x; cat \"$n\"",
        "n=$(ls); printf -vn x; cat \"$n\"",
        "n=$(ls); printf -'v'\"n\" x; cat \"$n\"",
        "n=$(ls); printf \"${o}n\" x; cat \"$n\"",
        "n=$(ls); printf $o n x; cat \"$n\"",
        "n=$(ls); printf '%s%n' x n; cat \"$n\"",
        "n=$(ls); printf \"%n\\\"\" n; cat \"$n\"",
        "n=$(ls); printf %n\\  n; cat \"$n\"",
        "n=$(ls); printf %n\\' n; cat \"$n\"",
        "n=$(ls); printf '%n' \"$o\"; cat \"$n\"",
        "n=$(ls); printf n=%n \"$o\"; cat \"$n\"",
        "n=$(ls); printf 'n=%s%n' x \"$o\"; cat \"$n\"",
        "n=$(ls); printf \"n=$x\" \"$o\"; cat \"$n\"",
        "n=$(ls); printf \"n=$x\" > a \"$o\"; cat \"$n\"",
        "n=$(ls); printf '%d' n=4; cat \"$n\"",
        "n=$(ls); printf '%*s' n=4 x; cat \"$n\"",
        "n=$(ls); echo $((n=4)); cat \"$n\"",
        "n=$(ls); echo \"$((n=4))\"; cat \"$n\"",
        "n=$(ls); echo $((4|echo n)); cat \"$n\"",
        "n=$(ls); echo $[n=4]; cat \"$n\"",
        "n=$(ls); echo \"$[ n=4 ]\"; cat \"$n\"",
        "n=$(ls); echo \"$a[n=4]\"; cat \"$n\"",
        "n=$(ls); echo ${a[ n=4 ]}; cat \"$n\"",
        "n=$(ls); echo ${n:=4}; cat \"$n\"",
        "n=$(ls); echo ${a:n=4}; cat \"$n\"",
        "n=$(ls); echo x | read n; cat \"$n\"",
        "n=$(ls); echo x {n}>a; cat \"$n\"",
        "n=$(ls); echo '$n'; cat \"$n\"",
        "n=$(ls); echo `n=4`; cat \"$n\"",
        "n=$(ls); echo $(unset n); cat \"$n\"",
        "n=$(ls); command printf -v n x; cat \"$n\"",
        "n=$(ls); $p n; cat \"$n\"",
        "n=$(ls); echo *(e:n=4:); cat \"$n\"",
        "n=$(ls); echo *(+n); cat \"$n\"",
        "n=$(ls); echo n=4 > a; . ./a; cat \"$n\"",
        "n=$(ls); echo n=4 > a; source ./a; cat \"$n\"",
        "n=$(ls); eval \"$(echo n=4)\"; cat \"$n\"",
        "n=$(ls); alias echo=read; echo n; cat \"$n\"",
        "n=$(ls); echo() { read \"$1\"; }; echo n; cat \"$n\"",
    ] {
        assert_eq!(read_out(command), None, "{command}");
    }
    for command in [
        "n=$(ls a | wc -l); printf -v n x; echo \"$n\"",
        "n=$(ls a | wc -l); printf -vn x; echo \"$n\"",
        "n=$(ls a | wc -l); echo $((n=4)); echo \"$n\"",
        "n=$(ls a | wc -l); echo x | read n; echo \"$n\"",
    ] {
        assert_eq!(project(command, |_| true), None, "{command}");
    }
}
