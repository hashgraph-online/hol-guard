use std::path::{Path, PathBuf};

use super::Sources;

#[test]
fn a_copied_path_is_bound_from_its_copy_and_masked_where_the_box_sees_it() {
    let base = tempfile::tempdir().unwrap();
    let copy = base.path().join("copy");
    std::fs::create_dir(&copy).unwrap();
    std::fs::write(copy.join(".env"), "A=1\n").unwrap();
    let seen = Path::new("/tmp/session-scratch");
    let sources = Sources([(seen.to_path_buf(), copy.clone())].into());
    let [flag, source, destination] = sources.bind(seen);
    assert_eq!(flag, "--ro-bind");
    assert_eq!(source, copy.to_string_lossy());
    assert_eq!(destination, seen.to_string_lossy());
    assert_eq!(sources.masks(seen).unwrap(), [(seen.join(".env"), false)]);
    let other = PathBuf::from("/tmp/uncopied");
    assert_eq!(sources.bind(&other)[1], sources.bind(&other)[2]);
}
