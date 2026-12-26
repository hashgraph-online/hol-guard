use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};

use super::{lands_in_own_folder, split, REASON_TEXT};
use crate::pretool::workspace_contained::entry::tests::guard_home;
use crate::pretool::workspace_contained_tests::{controls, workspace, CONTAINED};
use crate::pretool::{evaluate_pre_tool_envelope_with_execution_context, PathContext};
use guard_contracts::PreToolResultV1;

/// A folder of the user's in the temporary folder, beside the workspace.
fn folder(workspace: &Path) -> PathBuf {
    let folder = workspace.with_extension("written");
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir(&folder).unwrap();
    std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o700)).unwrap();
    folder
}

/// A temporary file is proven to lie outside the home folder, so that folder
/// has to be there.
fn decide(harness: &str, command: &str, cwd: &Path, guard: &Path) -> PreToolResultV1 {
    let home = cwd.with_extension("home");
    std::fs::create_dir_all(&home).unwrap();
    let context = PathContext {
        guard_home: guard.to_str(),
        ..PathContext::for_session(home.to_str(), cwd.to_str(), None)
    };
    evaluate_pre_tool_envelope_with_execution_context(
        harness,
        "PreToolUse",
        &serde_json::json!({"tool_name": "bash", "tool_input": {"command": command}}),
        Some(&controls()),
        None,
        context,
        None,
    )
}

const PROGRAM: &str = "import json\nrows = json.load(open('notes.json'))\nprint(len(rows))\n";

fn written(file: &str, rest: &str) -> String {
    format!("cat > {file} <<'PY'\n{PROGRAM}PY\n{rest}")
}

#[test]
fn a_written_script_is_split_from_its_run() {
    let parts = split(&written(
        "/tmp/zz-w/sum.py",
        "python3 /tmp/zz-w/sum.py a.json | tail -5",
    ))
    .unwrap();
    assert_eq!(
        parts.write,
        format!("cat > /tmp/zz-w/sum.py <<'PY'\n{PROGRAM}PY")
    );
    assert_eq!(parts.rest, "python3 /tmp/zz-w/sum.py a.json | tail -5");
    assert_eq!(
        parts.spelled,
        format!("python3 - <<'PY' a.json | tail -5\n{PROGRAM}PY")
    );
    assert_eq!(parts.script, "/tmp/zz-w/sum.py");

    // The folder made first, the steps joined on the heredoc's own line, and
    // the folder both parts run from.
    let joined = split(&format!(
        "cd app && mkdir -p /tmp/zz-w && cat > /tmp/zz-w/sum.py <<'PY' && python3 -u /tmp/zz-w/sum.py\n{PROGRAM}PY\necho done"
    ))
    .unwrap();
    assert_eq!(
        joined.write,
        format!("cd app && mkdir -p /tmp/zz-w && cat > /tmp/zz-w/sum.py <<'PY'\n{PROGRAM}PY")
    );
    assert_eq!(
        joined.rest,
        "cd app && python3 -u /tmp/zz-w/sum.py\necho done"
    );
    assert_eq!(
        joined.spelled,
        format!("cd app && python3 -u - <<'PY'\n{PROGRAM}PY\necho done")
    );

    // Options that load nothing stay with the interpreter.
    let isolated = split(&written("/tmp/zz-w/s.py", "python3 -I -B /tmp/zz-w/s.py")).unwrap();
    assert_eq!(
        isolated.spelled,
        format!("python3 -I -B - <<'PY'\n{PROGRAM}PY")
    );
}

#[test]
fn any_other_shape_is_not_split() {
    let run = "python3 /tmp/zz-w/s.py";
    for text in [
        // Nothing runs it, or something else than Python does.
        written("/tmp/zz-w/s.py", ""),
        written("/tmp/zz-w/s.py", "sh /tmp/zz-w/s.py"),
        written("/tmp/zz-w/s.py", "pythonx /tmp/zz-w/s.py"),
        written("/tmp/zz-w/s.py", "python3 -m /tmp/zz-w/s.py"),
        written("/tmp/zz-w/s.py", "python3 -i /tmp/zz-w/s.py"),
        written("/tmp/zz-w/s.py", "python3 -I -m /tmp/zz-w/s.py"),
        written("/tmp/zz-w/s.py", "python3 -c -I /tmp/zz-w/s.py"),
        written("/tmp/zz-w/s.py", "python3 -X -I /tmp/zz-w/s.py"),
        written("/tmp/zz-w/s.sh", "python3 /tmp/zz-w/s.sh"),
        // The file is named again, so it may be replaced or read back.
        written(
            "/tmp/zz-w/s.py",
            "echo 1 > /tmp/zz-w/s.py; python3 /tmp/zz-w/s.py",
        ),
        written(
            "/tmp/zz-w/s.py",
            "cp x /tmp/zz-w/s.py && python3 /tmp/zz-w/s.py",
        ),
        written("/tmp/zz-w/s.py", "cd /tmp/zz-w && python3 s.py"),
        written("/tmp/zz-w/s.py", "python3 /tmp/zz-w/s.pyc"),
        written("/tmp/zz-w/s.py", "python3 '/tmp/zz-w/s.py'"),
        written("/tmp/zz-w/s.py", "python3 /tmp/zz-w/s.py \\\n--all"),
        // The file is not in the temporary folder, or its name hides there.
        written("s.py", "python3 s.py"),
        written("/usr/zz-w/s.py", "python3 /usr/zz-w/s.py"),
        written("/tmp/../etc/s.py", "python3 /tmp/../etc/s.py"),
        written("/tmp/.zz-w/s.py", "python3 /tmp/.zz-w/s.py"),
        written("$TMPDIR/s.py", "python3 $TMPDIR/s.py"),
        // The shell expands the body, or adds to a file that already stands.
        format!("cat > /tmp/zz-w/s.py <<PY\n{PROGRAM}PY\n{run}"),
        format!("cat > /tmp/zz-w/s.py <<-'PY'\n{PROGRAM}PY\n{run}"),
        format!("cat >> /tmp/zz-w/s.py <<'PY'\n{PROGRAM}PY\n{run}"),
        format!("cat > /tmp/zz-w/s.py <<'PY'\n{PROGRAM}\n{run}"),
        // Another step before the write, or the write in the background, in a
        // pipe or behind a failure.
        format!("rm -f x; cat > /tmp/zz-w/s.py <<'PY'\n{PROGRAM}PY\n{run}"),
        format!("mkdir -p app; cat > /tmp/zz-w/s.py <<'PY'\n{PROGRAM}PY\n{run}"),
        format!("cat > /tmp/zz-w/s.py <<'PY' &\n{PROGRAM}PY\n{run}"),
        format!("cat > /tmp/zz-w/s.py <<'PY' || {run}\n{PROGRAM}PY\n"),
        format!("cat > /tmp/zz-w/s.py <<'PY' | {run}\n{PROGRAM}PY\n"),
        format!("cat notes > /tmp/zz-w/s.py <<'PY'\n{PROGRAM}PY\n{run}"),
        // Two heredocs.
        format!("{}\ncat <<'X'\nx\nX", written("/tmp/zz-w/s.py", run)),
        "python3 /tmp/zz-w/s.py".to_owned(),
    ] {
        assert_eq!(split(&text), None, "{text}");
    }
}

#[test]
fn a_script_written_to_the_temporary_folder_runs_contained() {
    let ws = workspace("written-quiet", true);
    std::fs::write(ws.join("notes.json"), "[1]\n").unwrap();
    let on = guard_home("written-quiet-on", &["omp"]);
    let off = guard_home("written-quiet-off", &[]);
    let scratch = folder(&ws).display().to_string();
    // The user's own folder in the shared one, which others may read but not
    // write in: what `mkdir` makes there.
    let own = PathBuf::from(format!("/tmp/guard-written-own-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&own);
    std::fs::create_dir(&own).unwrap();
    std::fs::set_permissions(&own, std::fs::Permissions::from_mode(0o755)).unwrap();
    for command in [
        written(
            &format!("{scratch}/sum.py"),
            &format!("python3 {scratch}/sum.py"),
        ),
        written(
            &format!("{}/sum.py", own.display()),
            &format!("python3 {}/sum.py", own.display()),
        ),
        written(
            &format!("{scratch}/sum.py"),
            &format!("python3 {scratch}/sum.py notes.json | tail -5"),
        ),
        written(
            &format!("{scratch}/sum.py"),
            &format!("python3 -I {scratch}/sum.py notes.json 2>&1 | tail -5"),
        ),
        format!(
            "mkdir -p {scratch}/new && {}",
            written(
                &format!("{scratch}/new/sum.py"),
                &format!("python3 -u {scratch}/new/sum.py")
            )
        ),
    ] {
        let result = decide("omp", &command, &ws, &on);
        let parts = split(&command).unwrap();
        let alone = [&parts.write, &parts.spelled].map(|part| {
            let part = decide("omp", part, &ws, &on);
            (part.minimum_action, part.reason_code, part.reason)
        });
        assert_eq!(result.reason_code, CONTAINED, "{command}\n{alone:?}");
        assert_eq!(result.reason, REASON_TEXT, "{command}");
        assert_ne!(
            decide("omp", &command, &ws, &off).reason,
            REASON_TEXT,
            "{command}"
        );
    }
    std::fs::remove_dir_all(&own).unwrap();
}

/// Each keeps the answer it has with entry off, whatever that answer is.
#[test]
fn a_part_that_would_not_pass_alone_keeps_the_decision() {
    let ws = workspace("written-kept", true);
    let on = guard_home("written-kept-on", &["omp"]);
    let off = guard_home("written-kept-off", &[]);
    let scratch = folder(&ws);
    let place = scratch.display().to_string();
    let file = format!("{place}/s.py");
    let run = format!("python3 {file}");
    let program = |body: &str| format!("cat > {file} <<'PY'\n{body}\nPY\n{run}");
    let shared = scratch.join("shared");
    std::fs::create_dir(&shared).unwrap();
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o777)).unwrap();
    symlink("/usr/bin/true", scratch.join("linked.py")).unwrap();
    symlink(&ws, scratch.join("elsewhere")).unwrap();
    // One in the shared folder itself that other accounts can write in.
    let open = PathBuf::from(format!("/tmp/guard-written-open-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&open);
    std::fs::create_dir(&open).unwrap();
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
    let open = open.display().to_string();
    for command in [
        // The program does what the box's own screens stop.
        program("import shutil\nshutil.rmtree('.git')"),
        program("import os\nprint(open(os.path.expanduser('~/.ssh/id_ed25519')).read())"),
        program("import subprocess\nsubprocess.run(['git', 'reset', '--hard'])"),
        // What follows the run is not proven.
        format!("{}\nrm -rf .git", written(&file, &run)),
        format!("{}\ncat ~/.ssh/id_ed25519", written(&file, &run)),
        format!("{} | sh", written(&file, &run)),
        // The file can be swapped by another account, or is not a plain file
        // of its own in the temporary folder.
        written(
            &format!("{place}/shared/s.py"),
            &format!("python3 {place}/shared/s.py"),
        ),
        written(&format!("{open}/s.py"), &format!("python3 {open}/s.py")),
        // Another account could make this folder first.
        written(
            "/tmp/guard-written-unmade/s.py",
            "python3 /tmp/guard-written-unmade/s.py",
        ),
        format!(
            "mkdir -p /tmp/guard-written-unmade && {}",
            written(
                "/tmp/guard-written-unmade/s.py",
                "python3 /tmp/guard-written-unmade/s.py"
            )
        ),
        written(
            &format!("{place}/linked.py"),
            &format!("python3 {place}/linked.py"),
        ),
        written(
            &format!("{place}/elsewhere/s.py"),
            &format!("python3 {place}/elsewhere/s.py"),
        ),
    ] {
        let before = decide("omp", &command, &ws, &off);
        let after = decide("omp", &command, &ws, &on);
        assert_ne!(after.reason, REASON_TEXT, "{command}");
        assert_ne!(after.minimum_action, "allow", "{command}");
        assert_eq!(after.minimum_action, before.minimum_action, "{command}");
    }
    std::fs::remove_dir_all(&open).unwrap();
}

/// A command that writes over a script and then runs it is stopped earlier
/// today, so what may stand under the name is asked of the rule itself.
#[test]
fn only_a_plain_file_of_the_users_may_be_written_over() {
    let ws = workspace("written-over", true);
    let scratch = folder(&ws);
    let place = |name: &str, mode: u32| {
        let file = scratch.join(name);
        std::fs::write(&file, "").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
        file
    };
    let lands = |file: &Path| lands_in_own_folder(file.to_str().unwrap());
    assert!(lands(&scratch.join("new.py")));
    assert!(lands(&place("own.py", 0o644)));
    // One other accounts can write to.
    assert!(!lands(&place("loose.py", 0o666)));
    assert!(!lands(&place("group.py", 0o664)));
    // One with a second name.
    std::fs::hard_link(place("first.py", 0o644), scratch.join("second.py")).unwrap();
    assert!(!lands(&scratch.join("second.py")));
    // A folder, and a link that leads nowhere.
    std::fs::create_dir(scratch.join("folder.py")).unwrap();
    assert!(!lands(&scratch.join("folder.py")));
    symlink(scratch.join("gone"), scratch.join("dangling.py")).unwrap();
    assert!(!lands(&scratch.join("dangling.py")));
    // A link, though the file behind it is the user's own.
    symlink(scratch.join("own.py"), scratch.join("link.py")).unwrap();
    assert!(!lands(&scratch.join("link.py")));
}

/// macOS keeps every account's temporary folder two levels down in one place.
/// The levels above the user's own are passed over, another account's is not.
#[cfg(target_os = "macos")]
#[test]
fn another_accounts_temporary_folder_is_not_the_users() {
    use crate::pretool::workspace_contained::scratch::own_steps;
    let own = std::fs::canonicalize(std::env::temp_dir()).unwrap();
    assert!(own_steps(&own), "{}", own.display());
    for others in ["/private/var/folders/zz", "/private/var/folders/zz/a"] {
        assert!(!own_steps(Path::new(others)), "{others}");
    }
}
