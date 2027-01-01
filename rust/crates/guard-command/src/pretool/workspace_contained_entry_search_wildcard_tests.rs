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

#[test]
fn a_wildcard_near_a_linked_credential_is_read_with_the_steps_beside_it() {
    // Under the build tree, not the system temporary folder: the read screen
    // refuses every path below `/private/var` for its own reason.
    let ws = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target")
        .join(format!("guard-wildcard-linked-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&ws);
    std::fs::create_dir_all(ws.join(".git")).expect("workspace");
    let ws = ws.canonicalize().expect("workspace");
    for folder in ["tests/unit-a", "tests/unit-b", "src"] {
        std::fs::create_dir_all(ws.join(folder)).expect("folder");
        std::fs::write(ws.join(folder).join("case.txt"), "a case\n").expect("file");
    }
    std::fs::write(ws.join(".env"), "KEY=SYNTHETIC_MARKER_ONLY\n").expect("settings");
    let prints = |command: &str| {
        let model = crate::parse_command(&crate::CommandModelRequestV1 {
            command: command.to_owned(),
            dialect: "posix".to_owned(),
            transport: "shell_string".to_owned(),
            extraction_provenance: "guard-shell".to_owned(),
        })
        .expect("model");
        super::prints_linked_credential(&model, &ws, None)
    };
    let removed = "rm -rf tests/unit-a; rg -n . tests/unit-a*";
    // No second name of the settings file: nothing to print.
    assert!(!prints(removed));
    std::fs::hard_link(ws.join(".env"), ws.join("src/note.txt")).expect("second name");
    assert!(prints(removed));
    assert!(prints("shopt -s nullglob; grep -rn . tests/unit-a*"));
    assert!(!prints("rg -n . tests/unit-a*"));
    // A folder with the wildcard's own name does not hide its neighbor.
    std::fs::create_dir_all(ws.join("tests/unit-*")).expect("literal name");
    assert!(!prints("rg -n . tests/unit-*"));
    std::fs::hard_link(ws.join(".env"), ws.join("tests/unit-b/note.txt")).expect("second name");
    assert!(prints("rg -n . tests/unit-*"));
    std::fs::remove_dir_all(&ws).expect("remove workspace");
}
