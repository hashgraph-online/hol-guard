use super::{names_bare, sets, status_for};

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

#[test]
fn only_a_printf_target_sets_the_name() {
    let words = |text: &str| text.split(' ').map(String::from).collect::<Vec<_>>();
    for (executable, arguments) in [
        ("printf", "-v rc %s x"),
        ("printf", "-vrc %s x"),
        ("printf", "'-v' 'rc' %s x"),
        ("printf", "-v \"rc[0]\" %s x"),
        ("printf", "-v $name %s x"),
        ("printf", "$opt %s x"),
    ] {
        assert!(
            sets(Some(executable), &words(arguments), "rc"),
            "{arguments}"
        );
    }
    for (executable, arguments) in [
        ("printf", "'rc=%u\\n' \"$rc\""),
        ("printf", "rc=%s $rc"),
        ("echo", "-v rc"),
        ("printf", "-v rcs %s x"),
        ("printf", "'%u %s\\n' \"$rc\" -vrc"),
        ("printf", "-- -vrc x"),
    ] {
        assert!(
            !sets(Some(executable), &words(arguments), "rc"),
            "{arguments}"
        );
    }
}
