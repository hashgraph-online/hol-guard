//! `find . -type f \( -name '*.py' -o -name '*.rst' \) -exec sed -i ... {} +`
//! edits only the names its group offers, so it runs in the workspace sandbox
//! the way the single-name walk does; a group that offers every name, or a
//! walk with no name bound at all, still reads as an edit of the whole
//! workspace and keeps its review.
use super::workspace_contained_tests::{host, reason, workspace, CONTAINED};

#[test]
fn a_rename_over_a_choice_of_names_runs_in_the_workspace_sandbox() {
    let ws = workspace("find-sed-group", true);
    for command in [
        "find . -type f \\( -name '*.py' -o -name '*.rst' \\) -exec sed -i 's/_reset\\b/_reset_impl/g' {} +",
        "find . -type f \\( -name '*.ts' -o -name '*.tsx' \\) -exec sed -i 's/old/new/g' {} \\;",
        "find src tests -type f \\( -name '*.py' -o -name '*.pyi' \\) -exec sed -i 's/a/b/g' {} +",
    ] {
        let got = reason("omp", command, &ws, true);
        if host() {
            assert_eq!(got, CONTAINED, "{command}");
        } else {
            assert_ne!(got, CONTAINED, "{command}");
        }
    }
    let _ = std::fs::remove_dir_all(ws);
}

#[test]
fn a_choice_that_reaches_every_name_keeps_its_review() {
    let ws = workspace("find-sed-group-review", true);
    for command in [
        "find . -type f \\( -name '*.py' -o -name '*' \\) -exec sed -i 's/a/b/' {} +",
        "find . -type f \\( -name '*.py' -o -name '[a-z]*' \\) -exec sed -i 's/a/b/' {} +",
        "find . -type f -exec sed -i 's/a/b/' {} +",
        "find . -type f \\( -name '*.py' -o -name '*.rst' \\) -exec sed -i 's/a/b/e' {} +",
    ] {
        assert_ne!(reason("omp", command, &ws, true), CONTAINED, "{command}");
    }
    let _ = std::fs::remove_dir_all(ws);
}
