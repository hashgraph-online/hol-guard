#![cfg(not(target_os = "macos"))]

//! `sed -i 's/one/two/' src/a.ts` is the bounded edit an agent's own edit
//! tool makes. The spelling Linux already took is taken on Windows for one file
//! whose name means nothing to another `sed`. An edit after a `cd` into a
//! folder keeps its review on both: nothing binds the folder that was checked
//! to the one the edit runs in. macOS runs these in its workspace sandbox.

use crate::windows_chains::*;
use std::path::{Path, PathBuf};

const HARNESSES: [&str; 3] = ["codex", "claude-code", "omp"];

fn write(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

fn edited_project() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let (fixture, home, work, other) = project();
    for root in [&work, &other] {
        write(&root.join("src/a.ts"), "export const one = 1;\n");
    }
    write(&work.join("src/AGENTS.md"), "# one\n");
    write(&work.join("AGENTS.md"), "# one\n");
    write(&work.join(".env"), "PORT=1\n");
    write(&work.join(".github/workflows/ci.yml"), "on: push\n");
    write(&work.join(".husky/pre-commit"), "npm test\n");
    write(&work.join("src/.hidden/a.ts"), "one\n");
    write(&home.join("notes.txt"), "one\n");
    let program = work.join("src/deploy.bat");
    write(&program, "echo one\n");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    (fixture, home, work)
}

fn spelled(path: &Path) -> String {
    path.to_str().unwrap().replace('\\', "/")
}

fn silent(verdict: &(String, String)) -> bool {
    matches!(verdict.0.as_str(), "allow" | "warn")
}

#[test]
fn an_in_place_edit_of_a_project_file_is_silent() {
    let (_fixture, home, work) = edited_project();
    for command in [
        "sed -i 's/one/two/' src/a.ts",
        "sed -i -E 's/(one)+/two/g' src/a.ts && grep -n two src/a.ts",
        "sed -i.bak 's/one/two/' src/a.ts",
        "sed -i -e 's|one|two|g' src/a.ts && cat src/a.ts | head -3",
    ] {
        for harness in HARNESSES {
            let verdict = weighed_in_session(&home, &work, harness, command);
            assert!(silent(&verdict), "{harness}: {command}: {verdict:?}");
        }
    }
}

#[test]
fn an_edit_that_leaves_the_project_or_does_more_is_not_silent() {
    let (_fixture, home, work) = edited_project();
    let root = spelled(&work);
    let above = spelled(&home);
    for command in [
        // The folder the edit runs in is not bound to the one checked.
        "cd src && sed -i 's/one/two/' a.ts".to_owned(),
        "cd src && sed -i.bak 's/one/two/' a.ts".to_owned(),
        "cd src && sed -i 's/one/two/' a.ts && grep -n two a.ts".to_owned(),
        "cd src && grep -n one a.ts && sed -i -e 's|one|two|g' a.ts && cat a.ts | head -3"
            .to_owned(),
        format!("cd \"{root}/src\" && sed -i 's/one/two/' a.ts"),
        // A folder whose name is hidden, or a file no edit may touch.
        "cd .github/workflows && sed -i 's/push/pull/' ci.yml".to_owned(),
        format!("cd \"{root}/.github/workflows\" && sed -i 's/push/pull/' ci.yml"),
        format!("cd \"{root}/.husky\" && sed -i 's/npm/npx/' pre-commit"),
        format!("cd \"{root}/.git\" && sed -i 's/bare/base/' config"),
        format!("cd \"{root}/src/.hidden\" && sed -i 's/one/two/' a.ts"),
        "cd src && sed -i 's/one/two/' .hidden/a.ts".to_owned(),
        "cd src && sed -i 's/one/two/' AGENTS.md".to_owned(),
        "cd src && sed -i 's/one/two/' agents.md".to_owned(),
        "cd src && sed -i 's/one/two/' deploy.bat".to_owned(),
        "sed -i 's/one/two/' src/deploy.bat".to_owned(),
        "sed -i 's/one/two/' AGENTS.md".to_owned(),
        "sed -i 's/PORT/HOST/' .env".to_owned(),
        // Outside the project.
        "cd src && sed -i 's/one/two/' ../../notes.txt".to_owned(),
        "cd src && sed -i 's/one/two/' ../AGENTS.md".to_owned(),
        "cd .. && sed -i 's/one/two/' notes.txt".to_owned(),
        "cd ../other-project && sed -i 's/one/two/' src/a.ts".to_owned(),
        format!("cd \"{above}\" && sed -i 's/one/two/' notes.txt"),
        format!("cd \"{above}/other-project\" && sed -i 's/one/two/' src/a.ts"),
        format!("cd src && sed -i 's/one/two/' \"{above}/notes.txt\""),
        // A script that runs a program or writes a second file.
        "cd src && sed -i 's/one/id/e' a.ts".to_owned(),
        "cd src && sed -i 's/one/two/w ../.env' a.ts".to_owned(),
        "sed -i 's/one/id/e' src/a.ts".to_owned(),
        "sed -i -e 's/one/two/' -e '1e id' src/a.ts".to_owned(),
        "cd src && sed -i \"s/one/$(id)/\" a.ts".to_owned(),
        // The edit could run where the `cd` did not lead, or on another file.
        "cd src; sed -i 's/one/two/' a.ts".to_owned(),
        "cd src || sed -i 's/one/two/' a.ts".to_owned(),
        "cd src && cd .. && sed -i 's/one/two/' src/a.ts".to_owned(),
        "cd src && ln -sf ../.env b.ts && sed -i 's/PORT/HOST/' b.ts".to_owned(),
        "cd src && mv a.ts b.ts && sed -i 's/one/two/' b.ts".to_owned(),
        "cd src && sed -i 's/one/two/' a.ts && rm -rf ../../other-project".to_owned(),
        "cd src && sed -i 's/one/two/' a.ts > ../.git/config".to_owned(),
    ] {
        for harness in HARNESSES {
            let verdict = weighed_in_session(&home, &work, harness, &command);
            assert!(!silent(&verdict), "{harness}: {command}: {verdict:?}");
        }
    }
}

/// Another `sed` found first on the path may read the file name as a script.
/// One that would open a file, or edit the next one, keeps its review.
#[cfg(windows)]
#[test]
fn an_edit_another_sed_would_read_as_a_script_is_not_silent() {
    let (_fixture, home, work) = edited_project();
    write(&work.join("web/notes.txt"), "one\n");
    write(&work.join("s/a/b/w/notes.txt"), "one\n");
    write(&work.join("src/b.ts"), "one\n");
    for (command, plain) in [
        (
            "sed -i 's/one/two/' web/notes.txt",
            "sed -i 's/one/two/' ./web/notes.txt",
        ),
        (
            "sed -i 's/one/two/' s/a/b/w/notes.txt",
            "sed -i.bak 's/one/two/' s/a/b/w/notes.txt",
        ),
        (
            "sed -i 's/one/two/' src/a.ts src/b.ts",
            "sed -i.bak 's/one/two/' src/a.ts src/b.ts",
        ),
    ] {
        for harness in HARNESSES {
            let verdict = weighed_in_session(&home, &work, harness, command);
            assert!(!silent(&verdict), "{harness}: {command}: {verdict:?}");
            let verdict = weighed_in_session(&home, &work, harness, plain);
            assert!(silent(&verdict), "{harness}: {plain}: {verdict:?}");
        }
    }
}

/// A link in the way is read where it leads. Making one on Windows needs a
/// right the machine may not give, so only Linux makes it here.
#[cfg(unix)]
#[test]
fn an_edit_through_a_link_out_of_the_project_is_not_silent() {
    let (_fixture, home, work) = edited_project();
    std::os::unix::fs::symlink(home.join("other-project/src"), work.join("linked")).unwrap();
    std::os::unix::fs::symlink(home.join("notes.txt"), work.join("src/notes.txt")).unwrap();
    for command in [
        "cd linked && sed -i 's/one/two/' a.ts",
        "sed -i 's/one/two/' linked/a.ts",
        "cd src && sed -i 's/one/two/' notes.txt",
    ] {
        let verdict = weighed_in_session(&home, &work, "claude-code", command);
        assert!(!silent(&verdict), "{command}: {verdict:?}");
    }
}
