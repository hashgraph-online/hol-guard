use super::{names_bare, status_for};

#[test]
fn only_the_named_variable_is_written_as_the_status() {
    for (text, expected) in [
        ("echo \"rc=$rc\"", "echo \"rc=$?\""),
        ("echo ${rc}x $rc", "echo $?x $?"),
        ("exit $rc", "exit $?"),
        ("echo $rcs ${rcs} $HOME rc", "echo $rcs ${rcs} $HOME rc"),
        ("echo ${rc:-x} $rc[1] $", "echo ${rc:-x} $rc[1] $"),
    ] {
        assert_eq!(status_for(text, "rc"), expected);
    }
}

#[test]
fn a_bare_use_of_the_name_is_seen() {
    for text in [
        "printf -v rc %s x",
        "rc=src",
        "read rc",
        "declare rc",
        "unset rc",
    ] {
        assert!(names_bare(text, "rc"), "{text}");
    }
    for text in ["echo $rc ${rc}", "echo $rcs rcs src", "exit $rc"] {
        assert!(!names_bare(text, "rc"), "{text}");
    }
}
