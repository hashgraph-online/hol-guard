//! A value printed as a whole double-quoted word of its own, as in `echo
//! "$(git rev-parse HEAD)"`, shows only what the inner command prints alone,
//! so it takes the display stand-in. A value that is the `printf` format, or
//! is glued to an option or the format, stays opaque.

use super::project;

fn projected(command: &str) -> Option<String> {
    project(command, |_| true)
}

#[test]
fn whole_quoted_values_take_the_display_stand_in() {
    let v = super::display::DISPLAY_VALUE;
    for (command, expected) in [
        (
            "echo \"$(git rev-parse HEAD)\"".to_owned(),
            format!("echo \"{v}\""),
        ),
        (
            "echo -n \"$(cat VERSION)\" \"$(cat x)\"".to_owned(),
            format!("echo -n \"{v}\" \"{v}\""),
        ),
        ("echo \"$(cat x)\"".to_owned(), format!("echo \"{v}\"")),
        (
            "printf '%s\\n' \"$(date)\"".to_owned(),
            format!("printf '%s\\n' \"{v}\""),
        ),
        (
            "printf '%s' \"$(cat workspace/notes)\" \"$(cat x)\"".to_owned(),
            format!("printf '%s' \"{v}\" \"{v}\""),
        ),
        (
            "echo \"$(git rev-parse --short HEAD) $(cat x)\"".to_owned(),
            format!("echo \"{v} {v}\""),
        ),
        (
            "echo \"$(cat x)$(cat y)\"; ls".to_owned(),
            format!("echo \"{v}{v}\"; ls"),
        ),
        (
            "echo -n \"[$(cat x)] / ($(cat y))\"".to_owned(),
            format!("echo -n \"[{v}] / ({v})\""),
        ),
        (
            "printf '%s\\n' \"$(cat x) \\\"$(cat y)\\\"\"".to_owned(),
            format!("printf '%s\\n' \"{v} \\\"{v}\\\"\""),
        ),
        (
            // A `$` that names nothing is text.
            "echo \"[$(cat x)] $ $(cat y)\"".to_owned(),
            format!("echo \"[{v}] $ {v}\""),
        ),
        (
            // The pipe is still judged on the projected text.
            "echo \"$(cat x)\" | sh".to_owned(),
            format!("echo \"{v}\" | sh"),
        ),
    ] {
        assert_eq!(projected(&command), Some(expected), "{command}");
    }
}

#[test]
fn values_that_are_the_format_or_glued_stay_opaque() {
    for command in [
        "printf \"$(cat x)\"",
        "printf \"$(cat x)\" y",
        "echo -e\"$(cat x)\"",
        "printf '%s'\"$(cat x)\"",
        "echo \"$(cat x)\"x",
        "printf \"$(cat x) $(cat y)\"",
        "printf '%s'\"$(cat x) $(cat y)\"",
        "echo -e\"$(cat x) $(cat y)\"",
        "echo \"$(cat x) $(cat y)\"x",
        "echo \"$(cat x)\"\" $(cat y)\"",
        "echo $(cat x) $(cat y)",
        "echo \"$(cat x) $(cat y)\"*",
        "echo *\\\n\"[$(cat x)] $(cat y)\"",
        "echo *\\ \"[$(cat x)] $(cat y)\"",
        "echo \"[$(cat x)] $$ $(cat y)\"",
        "rg TODO -g \"$(date +%Y)*\"",
        "echo \"${X:-$(cat x)}\"",
        "echo \"\\${X:-$(cat x)}\"",
        "echo \"${X:-$(cat x)} $(cat y)\"",
        "ls \"$(cat x)/$(cat y)\"",
    ] {
        assert_eq!(projected(command), None, "{command}");
    }
}
