//! A plain lowercase scalar set earlier in the chain, as in
//! `n=1; echo "$(date)"`, reaches neither the shell's own state nor a program
//! the inner command runs, so the printed value still takes the display
//! stand-in. An assignment the shell or a program does read keeps the value
//! opaque.

use super::super::project;
use super::DISPLAY_VALUE;

fn projected(command: &str) -> Option<String> {
    project(command, |_| true)
}

#[test]
fn a_plain_scalar_before_a_printed_value_keeps_the_stand_in() {
    let v = DISPLAY_VALUE;
    for (command, expected) in [
        ("x=1; echo \"$(date)\"", format!("x=1; echo \"{v}\"")),
        (
            "count=0 && echo \"$(cat README.md)\"",
            format!("count=0 && echo \"{v}\""),
        ),
        (
            "name=report; echo \"$name: $(wc -l < notes.txt)\"",
            format!("name=report; echo \"$name: {v}\""),
        ),
        (
            "a=1 b_2=x; printf '%s\\n' \"$(git rev-parse HEAD)\"",
            format!("a=1 b_2=x; printf '%s\\n' \"{v}\""),
        ),
        (
            "for f in a b; do n=1; echo \"$(date)\"; done",
            format!("for f in a b; do n=1; echo \"{v}\"; done"),
        ),
    ] {
        assert_eq!(projected(command), Some(expected), "{command}");
    }
}

#[test]
fn an_assignment_the_shell_or_a_program_reads_keeps_the_value_opaque() {
    for command in [
        "PATH=/tmp; echo \"$(date)\"",
        "Path=/tmp; echo \"$(date)\"",
        "path=/tmp; echo \"$(date)\"",
        "fpath=/tmp; echo \"$(date)\"",
        "argv=x; echo \"$(date)\"",
        "functions=x; echo \"$(date)\"",
        "mapfile=x; echo \"$(date)\"",
        "http_proxy=x; echo \"$(date)\"",
        "no_proxy=x; echo \"$(date)\"",
        "x=(a b); echo \"$(date)\"",
        "x+=1; echo \"$(date)\"",
        "x[1]=1; echo \"$(date)\"",
        "export x=1; echo \"$(date)\"",
        "local x=1; echo \"$(date)\"",
        "x=1; cd /tmp; echo \"$(date)\"",
        "echo \"${x=1}\" \"$(date)\"",
    ] {
        assert_eq!(projected(command), None, "{command}");
    }
}
