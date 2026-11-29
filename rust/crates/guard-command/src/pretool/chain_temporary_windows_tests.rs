//! Git Bash writes its temporary directory as `/tmp`, which Windows reads as
//! the profile's `AppData\Local\Temp` folder.

use super::profile_temporary_spelling as host_temporary_spelling;

const HOME: &str = r"C:\Users\agent";

#[test]
fn a_tmp_word_names_the_profile_temporary_folder() {
    let spell = |value: &str, home: Option<&str>| host_temporary_spelling(value, home).into_owned();
    let temp = r"C:\Users\agent\AppData\Local\Temp";
    assert_eq!(
        spell("/tmp/notes.log", Some(HOME)),
        format!(r"{temp}\notes.log")
    );
    assert_eq!(
        spell("/tmp/run/notes.log", Some(HOME)),
        format!(r"{temp}\run\notes.log")
    );
    assert_eq!(
        spell("/tmp/notes.log", Some(r"C:\Users\agent\")),
        format!(r"{temp}\notes.log")
    );
}

#[test]
fn every_other_word_is_left_as_written() {
    for value in [
        "/tmp",
        "/tmp/",
        "/tmp//notes.log",
        "/tmp/../notes.log",
        "/tmp/./notes.log",
        r"/tmp/a\b",
        "/tmp/c:notes",
        "/var/tmp/notes.log",
        "tmp/notes.log",
        r"C:\Users\agent\AppData\Local\Temp\notes.log",
    ] {
        assert_eq!(host_temporary_spelling(value, Some(HOME)), value, "{value}");
    }
    assert_eq!(
        host_temporary_spelling("/tmp/notes.log", None),
        "/tmp/notes.log"
    );
    assert_eq!(
        host_temporary_spelling("/tmp/notes.log", Some("relative")),
        "/tmp/notes.log"
    );
}

#[test]
fn a_home_whose_temporary_folder_is_not_temp_keeps_the_word() {
    // No such profile exists, so TEMP cannot name its temporary folder.
    assert_eq!(
        super::host_temporary_spelling("/tmp/notes.log", Some(HOME)),
        "/tmp/notes.log"
    );
}
