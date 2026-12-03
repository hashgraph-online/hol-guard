//! Recursive searches that reach the code of a credential feature, such as a
//! secrets command-line tool's test vectors in `testdata/secrets_cli/`.

use super::{fixture, write, write_index};
use std::path::PathBuf;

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
    assert_eq!(blocker("export"), None);
    for stored in [
        "secrets/app.json",
        "deploy/prod-secrets/app.json",
        ".secrets-cli/app.json",
    ] {
        write(&project.join(stored), "{\"name\": \"list\"}\n");
        let mut index = program.to_vec();
        index.push(stored);
        write_index(&project.join(".git"), &index);
        assert_eq!(blocker("export"), Some(PathBuf::from(stored)), "{stored}");
        std::fs::remove_file(project.join(stored)).unwrap();
    }
}
