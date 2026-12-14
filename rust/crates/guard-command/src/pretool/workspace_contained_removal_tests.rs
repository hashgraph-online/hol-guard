use std::path::Path;

/// A destructive operand is resolved from the directory its segment runs
/// in. `cd build && rm -f ../*` names every entry at the workspace root,
/// which is the loss this screen refuses, even though the same operand
/// read from the root would point at the root's parent.
#[test]
fn a_parent_glob_after_a_descent_names_the_workspace_root() {
    let workspace = Path::new("/synthetic/workspace");
    assert!(super::broad_target("../*", workspace, 1));
    assert!(super::broad_target("..", workspace, 1));
    assert!(super::broad_target("../../*", workspace, 2));
    // Without a proven descent the same operand leaves the workspace, and
    // the reach checks refuse it before this one is asked.
    assert!(!super::broad_target("../*", workspace, 0));
    // A named entry one level down is ordinary build output.
    assert!(!super::broad_target("../target", workspace, 1));
    assert!(!super::broad_target("out", workspace, 1));
}
