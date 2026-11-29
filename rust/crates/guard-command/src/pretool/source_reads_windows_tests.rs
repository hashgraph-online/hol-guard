//! A Windows drive path names a source file as plainly as a Unix path does, so
//! a credential word in the file's name describes code on both.

use super::plain_source_code_path;

#[test]
fn a_drive_path_names_a_plain_source_file() {
    for path in [
        r"C:\work\app\secret_source.py",
        "C:/work/app/secret_source.py",
        r"D:\a\password_policy.ts",
    ] {
        assert!(plain_source_code_path(path), "{path}");
    }
}

#[test]
fn only_a_complete_drive_spelling_of_a_source_file_is_plain() {
    for path in [
        r"C:\work\app\secret.env",
        r"C:\work\my secret.py",
        r"C:work\secret.py",
        r"\\host\share\secret.py",
        r"C:\work\app\a:stream.py",
        r"C:\work\app\$secret.py",
        r"C:\work\app\*.py",
        r"C:\work\app\secret.txt",
    ] {
        assert!(!plain_source_code_path(path), "{path}");
    }
}
