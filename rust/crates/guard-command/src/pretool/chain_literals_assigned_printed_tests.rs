use super::super::{display::DISPLAY_VALUE, inline_one};

fn read(command: &str) -> Option<String> {
    inline_one(command).map(|inlined| inlined.text)
}

#[test]
fn a_printed_part_of_a_kept_value_is_printed_text() {
    for part in [
        "${h:0:9}",
        "${h:0:-1}",
        "${h: -7:-1}",
        "${h:4}",
        "${h: -7}",
        "${h: -7:3}",
        "${#h}",
        "${h#v}",
        "${h##*/}",
        "${h%.md}",
        "${h%%.*}",
        "${h:-none}",
        "${h:-}",
        "${h-none}",
    ] {
        for (head, tail) in [
            ("echo \"=== ", " ===\""),
            ("echo ", ""),
            ("printf '%s\\n' \"", "\""),
        ] {
            let command = format!("h=$(git rev-parse HEAD); {head}{part}{tail}");
            assert_eq!(
                read(&command),
                Some(format!("git rev-parse HEAD; {head}{DISPLAY_VALUE}{tail}")),
                "{command}"
            );
        }
    }
}

#[test]
fn a_part_that_runs_sets_or_steers_anything_is_not_read() {
    for part in [
        "${h:n:9}",
        "${h:0:n}",
        "${h:$n}",
        "${h:a[$(id)]}",
        "${h:$(id)}",
        "${h:0:`id`}",
        "${h:=x}",
        "${h=x}",
        "${h:?gone}",
        "${h?gone}",
        "${h:+x}",
        "${h#$(id)}",
        "${h%\"$x\"}",
        "${h:-$(id)}",
        "${h:-$x}",
        "${h/a/b}",
        "${h//a/b}",
        "${h@P}",
        "${!h}",
        "${#h[@]}",
        "${h[0]}",
        "${h^^}",
        "${h:h}",
        "${h:0:9:1}",
        "${h:0:-}",
        "${h:0:--1}",
        "${h:}",
        "${h#}",
        "\\${h:0:9}",
    ] {
        let command = format!("h=$(git rev-parse HEAD); echo \"{part}\"");
        assert_eq!(read(&command), None, "{command}");
    }
}

#[test]
fn a_part_that_is_used_rather_than_printed_is_not_read() {
    for command in [
        "h=$(git rev-parse HEAD); git log -1 \"${h:0:9}\"",
        "h=$(cat name); ${h:0:9} --version",
        "h=$(cat name); echo done > ${h%.md}",
        "h=$(cat name); echo \"${h:0:9}\" | sh",
        "h=$(cat name); cat ${h##*/}",
        "h=$(cat name); echo() { sh -c \"$1\"; }; echo \"${h:0:9}\"",
    ] {
        assert_eq!(read(command), None, "{command}");
    }
}
