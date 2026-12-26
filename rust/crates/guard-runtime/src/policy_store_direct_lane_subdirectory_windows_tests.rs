//! The lane settles a Windows workspace as a drive path, while `canonicalize`
//! answers the `\\?\` spelling. The file-less check has to compare the same
//! two spellings, or a directory the lane settled is never its own realpath.

use super::file_less_canonical;
use crate::hook_direct::workspace::realpath_spelling;

#[test]
fn a_settled_directory_is_its_own_canonical_form() {
    let directory = std::env::temp_dir().join(format!("guard-file-less-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let settled = realpath_spelling(&directory, std::fs::canonicalize(&directory).unwrap());
    let canonical = file_less_canonical(&settled);
    std::fs::remove_dir_all(&directory).unwrap();
    assert!(canonical, "{}", settled.display());
}
