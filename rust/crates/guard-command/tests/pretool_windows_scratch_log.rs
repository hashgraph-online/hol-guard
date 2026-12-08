#![cfg(windows)]

//! A contained run's `> /tmp/<name>.log` is written by the sink in the
//! profile's temporary folder, which Git Bash mounts as `/tmp`. Every other
//! destination under `/tmp` keeps its review.
//!
//! Reading `/tmp` as that folder depends on this process's `TEMP` and `TMP`,
//! which are process-wide, so the whole test runs as one sequence.

mod windows_chains;

use std::path::Path;
use windows_chains::*;

const TSC: &str = "node ./node_modules/typescript/bin/tsc -p tsconfig.json --noEmit --pretty false";
const HARNESSES: [&str; 3] = ["codex", "claude-code", "omp"];

fn temporary_folder(home: &Path) -> std::path::PathBuf {
    let folder = home.join("AppData").join("Local").join("Temp");
    std::fs::create_dir_all(&folder).unwrap();
    folder
}

fn kept(home: &Path, work: &Path, command: &str) -> bool {
    HARNESSES.iter().all(|harness| {
        let verdict = weighed(home, work, harness, command);
        let ok = contained(&verdict);
        if !ok {
            eprintln!("NOT CONTAINED {harness}: {command}: {verdict:?}");
        }
        ok
    })
}

fn reviewed(home: &Path, work: &Path, command: &str) -> bool {
    HARNESSES.iter().all(|harness| {
        let verdict = weighed(home, work, harness, command);
        !contained(&verdict) && verdict.0 != "allow"
    })
}

#[test]
fn a_scratch_log_in_the_profile_temporary_folder_is_contained_and_nothing_else_is() {
    let (_fixture, home, work, _other) = project();
    touch(&work.join("node_modules/typescript/bin/tsc"));
    touch(&work.join("tsconfig.json"));
    let folder = temporary_folder(&home);
    let (_stranger, stranger_home, stranger_work, _) = project();
    touch(&stranger_work.join("node_modules/typescript/bin/tsc"));
    temporary_folder(&stranger_home);
    let run = "node node_modules/jest/bin/jest.js";

    // TEMP and TMP elsewhere: `/tmp` is not the profile folder, so the word
    // names a file the sink cannot prove and the review stays.
    let elsewhere = tempfile::tempdir().unwrap();
    let elsewhere = std::fs::canonicalize(elsewhere.path()).unwrap();
    std::env::set_var("TEMP", &elsewhere);
    std::env::set_var("TMP", &elsewhere);
    let command = format!(
        "{TSC} > /tmp/hg-typecheck-scratch.log 2>&1 && echo TYPES_CLEAN || echo TYPES_FAILED"
    );
    assert!(reviewed(&home, &work, &command), "TEMP elsewhere");

    // A log inside the workspace is the baseline the scratch log must match.
    // With no log at all the run keeps its read-only route.
    let command_in_root = format!("{TSC} > tsc.log 2>&1");
    assert!(kept(&home, &work, &command_in_root), "baseline in root");
    // The planner reads a report only behind a scratch log.
    assert!(
        reviewed(
            &home,
            &work,
            &format!("{TSC} > tsc.log 2>&1 && echo TYPES_CLEAN || echo TYPES_FAILED")
        ),
        "report behind a log in the root"
    );

    // TEMP is the profile folder.
    std::env::set_var("TEMP", &folder);
    std::env::set_var("TMP", &folder);
    for command in [
        command.clone(),
        format!("{TSC} > /tmp/hg-typecheck-scratch.log 2>&1"),
        format!("{TSC} > /tmp/hg-typecheck-scratch.log"),
        format!("{run} > /tmp/hg-scratch.txt 2>&1 && echo CLEAN || echo FAILED"),
        format!("{run} > /tmp/hg-scratch.out 2>/dev/null"),
        format!("{run} >/tmp/hg-scratch.log 2>&1; echo done"),
        format!("{run} > /tmp/hg-scratch.log 2>&1 && echo CLEAN"),
        format!("{run} > /tmp/hg-scratch.log 2>&1 || echo FAILED"),
        format!("{run} > /tmp/hg-scratch.log && echo CLEAN || echo FAILED"),
        // Reading the log back is a read the hook judges on its own, of the
        // same profile folder the sink wrote.
        format!("{run} > /tmp/hg-scratch.log 2>&1 && tail -5 /tmp/hg-scratch.log"),
        format!("{run} > /tmp/hg-scratch.log; tail -3 /tmp/hg-scratch.log"),
        "cd dashboard && node node_modules/vite/bin/vite.js build > /tmp/hg-scratch.log 2>&1 && echo CLEAN || echo FAILED".to_owned(),
    ] {
        assert!(kept(&home, &work, &command), "{command}");
    }
    // A regular file already there is replaced.
    std::fs::write(folder.join("hg-existing.log"), "old").unwrap();
    assert!(kept(
        &home,
        &work,
        &format!("{run} > /tmp/hg-existing.log 2>&1")
    ));

    // A home whose profile folder is not TEMP does not read `/tmp` that way.
    assert!(
        reviewed(&stranger_home, &stranger_work, &command),
        "other profile"
    );

    // TMP alone elsewhere is enough to refuse.
    std::env::set_var("TMP", &elsewhere);
    assert!(reviewed(&home, &work, &command), "TMP elsewhere");
    std::env::set_var("TMP", &folder);
    assert!(kept(&home, &work, &command), "restored");

    // Destinations the sink never writes.
    std::fs::create_dir(folder.join("hg-folder.log")).unwrap();
    std::fs::create_dir(folder.join("hg-real-dir")).unwrap();
    std::fs::write(folder.join("hg-real-file.log"), "x").unwrap();
    std::os::windows::fs::symlink_file(folder.join("hg-real-file.log"), folder.join("hg-link.log"))
        .unwrap();
    std::os::windows::fs::symlink_dir(folder.join("hg-real-dir"), folder.join("hg-dir-link.log"))
        .unwrap();
    for word in [
        "/tmp/sub/x.log",
        "/tmp/hg-real-dir/x.log",
        "/tmp/../x.log",
        "/tmp/.x.log",
        "/tmp/x.sh",
        "/tmp/x.ps1",
        "/tmp/x",
        "/tmp/CON.log",
        "/tmp/x:stream.log",
        "/tmp/hg-folder.log",
        "/tmp/hg-link.log",
        "/tmp/hg-dir-link.log",
        "/var/tmp/x.log",
        "/etc/x.log",
        "/x.log",
    ] {
        let command = format!("{run} > {word} 2>&1 && echo CLEAN || echo FAILED");
        assert!(reviewed(&home, &work, &command), "{word}");
    }
    for command in [
        format!("{run} >> /tmp/x.log"),
        format!("{run} >> /tmp/x.log 2>&1"),
        format!("{run} > /tmp/x.log > /tmp/y.log"),
        format!("{run} > /tmp/x.log 2> /tmp/y.log"),
        format!("{run} 2>&1 > /tmp/x.log"),
        format!("{run} &> /tmp/x.log"),
        format!("{run} >| /tmp/x.log"),
        format!("{run} > /tmp/x.log | tail -5"),
        format!("{run} > /tmp/$USER.log"),
        format!("{run} > /tmp/x.log && cp /tmp/x.log ../x.log"),
        // A report the planner cannot hang on the scratch run alone.
        format!("{run} > /tmp/x.log 2>&1 && echo A || echo B && echo C"),
        format!("{run} > /tmp/x.log 2>&1; echo \"status=$?\""),
        format!("echo start && {run} > /tmp/x.log 2>&1 && echo A || echo B"),
        format!("{run} 2>&1 | tail -3 && {run} > /tmp/x.log 2>&1 && echo A || echo B"),
        format!("{run} > /tmp/x.log 2>&1 && echo A || echo \"$HOME\""),
    ] {
        assert!(reviewed(&home, &work, &command), "{command}");
    }
    // Nothing the refusals touched was written.
    for name in ["x.log", "y.log", ".x.log", "x.sh", "x"] {
        assert!(!folder.join(name).exists(), "{name}");
    }
}
