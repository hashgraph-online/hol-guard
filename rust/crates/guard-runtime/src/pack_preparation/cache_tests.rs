use super::*;

fn names(directory: &Path) -> Vec<String> {
    let entries = fs::read_dir(directory).unwrap();
    entries
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect()
}

#[test]
fn an_out_of_date_file_is_replaced_only_when_asked() {
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().canonicalize().unwrap().join("sets");
    let path = directory.join("program.json");
    for existing in [Existing::Identical, Existing::Keep, Existing::Replace] {
        let _ = fs::remove_file(&path);
        assert!(publish(&path, b"first", existing).is_ok());
        assert!(publish(&path, b"first", existing).is_ok());
        let second = publish(&path, b"second", existing);
        assert_eq!(second.is_err(), existing == Existing::Identical);
        let expected: &[u8] = if existing == Existing::Replace {
            b"second"
        } else {
            b"first"
        };
        assert_eq!(fs::read(&path).unwrap(), expected);
        // No temporary file stays behind.
        assert_eq!(names(&directory), ["program.json"]);
    }
}
