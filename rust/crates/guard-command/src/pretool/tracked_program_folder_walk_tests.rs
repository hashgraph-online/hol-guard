//! Recursive searches that reach the code of a credential feature, such as a
//! secrets command-line tool's test vectors in `testdata/secrets_cli/`.

use super::{fixture, write, write_index};
use std::path::{Path, PathBuf};

/// The same home and containment check the store screen makes.
fn under_process_home(project: &Path) -> bool {
    use super::super::super::stores::{below_home, process_home};
    process_home().is_some_and(|home| below_home(project, Path::new(&home)))
}

/// A folder named for a credential feature and ending on a program word holds
/// that program's code, so a clean committed file inside it is searched like
/// any other. A store beside it, or around it, still stops the walk.
#[test]
fn a_walk_passes_committed_files_in_a_credential_tool_s_folder() {
    let (home, project) = fixture();
    let blocker = |pattern: &str| {
        let clearance = crate::pretool::search_pattern_clearance::PatternClearance::new(pattern);
        crate::pretool::search_scope::content_search_blocker(
            project.to_str().unwrap(),
            home.to_str(),
            project.to_str(),
            clearance.as_ref(),
        )
    };
    let program = [
        "src/one.ts",
        "crates/runtime/testdata/secrets_cli/cases.json",
        "packages/credentials-sdk/src/index.ts",
    ];
    write(&project.join(program[0]), "export const one = 1;\n");
    write(
        &project.join(program[1]),
        "{\"cases\": [{\"name\": \"list\"}]}\n",
    );
    write(&project.join(program[2]), "export const list = () => [];\n");
    write_index(&project.join(".git"), &program);
    // The exception holds only for a repository below the home directory the
    // process runs with; elsewhere the folders still read as stores.
    let below_home = under_process_home(&project);
    if below_home {
        assert_eq!(blocker("export"), None);
    } else {
        assert!(blocker("export").is_some());
    }
    for stored in [
        "secrets/app.json",
        "deploy/prod-secrets/app.json",
        ".secrets-cli/app.json",
    ] {
        write(&project.join(stored), "{\"name\": \"list\"}\n");
        let mut index = program.to_vec();
        index.push(stored);
        write_index(&project.join(".git"), &index);
        // Outside the home the program files are stores too, and the walk
        // may reach one of them first.
        let found = blocker("export");
        if below_home {
            assert_eq!(found, Some(PathBuf::from(stored)), "{stored}");
        } else {
            assert!(found.is_some(), "{stored}");
        }
        std::fs::remove_file(project.join(stored)).unwrap();
    }
}

/// Shell `rg -g` skips reading a committed file plain `rg` would reach, but
/// not one in a program folder: that file is still read, and a
/// credential-shaped value in it holds the search.
#[test]
fn an_rg_glob_reads_committed_files_in_a_credential_tool_s_folder() {
    let (home, project) = fixture();
    let vectors = "crates/runtime/testdata/secrets_cli/credentials.json";
    let rg = || {
        crate::pretool::search_scope::rg_glob_scope_proven(
            &[project.to_str().unwrap()],
            &["*.json"],
            home.to_str(),
            project.to_str(),
            false,
        )
    };
    write(&project.join("src/one.ts"), "export const one = 1;\n");
    write(
        &project.join(vectors),
        "{\"cases\": [{\"name\": \"list\"}]}\n",
    );
    write_index(&project.join(".git"), &["src/one.ts", vectors]);
    assert_eq!(rg(), under_process_home(&project));
    let key = concat!("AKIA", "ZT4MW9QH", "B6KXN3RV");
    write(
        &project.join(vectors),
        &format!("{{\"cases\": [{{\"aws_access_key_id\": \"{key}\"}}]}}\n"),
    );
    assert!(!rg());
}
