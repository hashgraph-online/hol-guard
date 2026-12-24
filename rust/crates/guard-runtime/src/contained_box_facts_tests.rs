use super::*;
use std::path::{Path, PathBuf};

fn classes(roots: &[&str]) -> Vec<RootClass> {
    reset();
    let roots: Vec<_> = roots.iter().map(PathBuf::from).collect();
    let (work, home) = (Path::new("/home/user/work"), Path::new("/home/user"));
    runtime_roots(&roots, work, Some(home));
    snapshot().runtime_roots.into_iter().collect()
}

#[test]
fn a_runtime_folder_is_recorded_by_the_kind_of_its_place() {
    assert_eq!(classes(&[]), [RootClass::System]);
    assert_eq!(classes(&["/usr/lib/runtime"]), [RootClass::System]);
    assert_eq!(classes(&["/usr/local"]), [RootClass::UsrLocal]);
    assert_eq!(
        classes(&["/opt/hostedtoolcache/runtime/1.0"]),
        [RootClass::ToolCache]
    );
    assert_eq!(classes(&["/home/user/.runtime"]), [RootClass::Home]);
    assert_eq!(
        classes(&["/home/user/work/env", "/opt/product"]),
        [RootClass::Workspace, RootClass::Other]
    );
}

#[test]
fn a_run_adds_its_boxes_up_and_a_new_run_starts_empty() {
    reset();
    preparing();
    mapped([3, 4].into_iter());
    preparing();
    mapped([5].into_iter());
    let facts = snapshot();
    assert_eq!(
        (facts.preparations, facts.mapped_files, facts.mapped_bytes),
        (2, 3, 12)
    );
    reset();
    assert!(snapshot().is_empty());
}

#[test]
fn a_record_holds_counts_and_fixed_words_only() {
    classes(&["/home/user/.runtime/private-name", "/usr/local"]);
    preparing();
    mapped([7].into_iter());
    assert_eq!(
        serde_json::to_value(snapshot()).unwrap(),
        serde_json::json!({"preparations": 1, "mapped_files": 1, "mapped_bytes": 7,
            "runtime_roots": ["usr_local", "home"]})
    );
    for other in [
        serde_json::json!({"preparations": 1, "mapped_files": 1, "mapped_bytes": 7,
            "runtime_roots": ["/home/user"]}),
        serde_json::json!({"preparations": 1, "mapped_files": 1, "mapped_bytes": 7,
            "runtime_roots": [], "path": "/home/user"}),
    ] {
        assert!(serde_json::from_value::<BoxFacts>(other).is_err());
    }
}
