use super::super::search_roots;
use super::wildcard_folder;
use crate::pretool::workspace_contained_tests::workspace;

fn words(text: &str) -> Vec<String> {
    text.split(' ').map(str::to_owned).collect()
}

#[test]
fn a_wildcard_in_the_last_part_searches_only_its_folder() {
    let ws = workspace("wildcard-folder", true)
        .canonicalize()
        .expect("workspace");
    std::fs::create_dir_all(ws.join("ci/checks")).expect("folder");
    std::fs::write(ws.join("ci/checks/one.py"), "x = 1\n").expect("file");
    std::fs::write(ws.join("notes.txt"), "x\n").expect("file");
    let folder = ws.join("ci/checks");
    for operand in ["ci/checks/*.py", "ci/checks/o?e.py", "./ci/checks/[a-z]*"] {
        assert_eq!(
            wildcard_folder(operand, &ws),
            Some(folder.clone()),
            "{operand}"
        );
    }
    assert_eq!(
        search_roots(&words("-rn x ci/checks/*.py"), false, &ws),
        vec![folder.clone()]
    );
    // A file named beside the wildcard does not hide the wildcard's folder.
    assert_eq!(
        search_roots(&words("-rn x notes.txt ci/checks/*.py"), false, &ws),
        vec![folder]
    );
    std::fs::remove_dir_all(&ws).expect("remove workspace");
}

#[test]
fn an_uncertain_wildcard_searches_the_whole_project() {
    let ws = workspace("wildcard-uncertain", true)
        .canonicalize()
        .expect("workspace");
    std::fs::create_dir_all(ws.join("ci/checks")).expect("folder");
    std::fs::create_dir_all(ws.join("linked")).expect("folder");
    std::fs::write(ws.join("notes.txt"), "x\n").expect("file");
    std::os::unix::fs::symlink(ws.join("ci"), ws.join("linked/away")).expect("link");
    for operand in [
        "*",
        "*/checks",
        "c*/checks/*.py",
        "ci/checks/.*",
        "ci/checks/{a,b}.py",
        "ci/checks/^*",
        "ci/checks/*(.)",
        "ci/missing/*.py",
        "linked/*",
        "../*",
    ] {
        assert_eq!(wildcard_folder(operand, &ws), None, "{operand}");
        assert_eq!(
            search_roots(&words(&format!("-rn x notes.txt {operand}")), false, &ws),
            vec![ws.clone()],
            "{operand}"
        );
    }
    std::fs::remove_dir_all(&ws).expect("remove workspace");
}
