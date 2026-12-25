use super::super::peel;
use super::{log_redirect, log_redirect_from, log_target};
use std::path::{Path, PathBuf};

fn workspace(name: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("guard-sinklog-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    root.canonicalize().unwrap()
}

/// A scratch log name in the system temporary directory, unique to this
/// test run, with nothing at it yet.
fn scratch(name: &str) -> (String, PathBuf) {
    let spelled = format!("/tmp/guard-sinklog-{}-{name}.log", std::process::id());
    let _ = std::fs::remove_file(&spelled);
    let resolved = std::fs::canonicalize("/tmp")
        .unwrap()
        .join(Path::new(&spelled).file_name().unwrap());
    (spelled, resolved)
}

fn chars(text: &str) -> Vec<char> {
    text.chars().collect()
}

#[cfg(unix)]
#[test]
fn a_typecheck_saved_to_a_scratch_log_is_peeled_with_its_report() {
    let root = workspace("typecheck");
    let (log, resolved) = scratch("typecheck");
    let command = format!(
        "node ./node_modules/typescript/bin/tsc --noEmit --pretty false > {log} 2>&1 && echo TYPES_CLEAN || echo TYPES_FAILED"
    );
    let core = peel(&command, root.to_str().unwrap(), None, None, false)
        .unwrap()
        .expect("the scratch log is peeled");
    assert_eq!(
        core.core,
        "node ./node_modules/typescript/bin/tsc --noEmit --pretty false"
    );
    assert_eq!(core.directory, root);
    let output = core.output.expect("the sink shapes the output");
    assert_eq!(output.kind, "all");
    assert!(output.merge_stderr);
    assert_eq!(output.file, Some(resolved));
    assert_eq!(output.success_label.as_deref(), Some("TYPES_CLEAN"));
    assert_eq!(output.failure_label.as_deref(), Some("TYPES_FAILED"));
}

#[cfg(unix)]
#[test]
fn standard_output_alone_and_the_combined_form_are_both_read() {
    let (log, resolved) = scratch("forms");
    for (command, merge) in [
        (format!("cargo check > {log}"), false),
        (format!("cargo check >{log} 2>&1"), true),
        (format!("cargo check &> {log}"), true),
        (format!("cargo check > {log}  2>&1  "), true),
    ] {
        let (start, file, merged) = log_redirect(&chars(&command)).expect(&command);
        assert_eq!(&command[..start], "cargo check", "{command}");
        assert_eq!(file, resolved, "{command}");
        assert_eq!(merged, merge, "{command}");
    }
}

#[cfg(unix)]
#[test]
fn other_redirect_spellings_are_never_read_as_a_scratch_log() {
    let (log, _) = scratch("spellings");
    for command in [
        // A digit touching `>` names a descriptor the sink does not model.
        format!("cargo check 1> {log}"),
        format!("cargo check 2> {log}"),
        // Appending keeps what the file held.
        format!("cargo check >> {log}"),
        format!("cargo check >| {log}"),
        // The redirect is only text inside a quote.
        format!("echo '> {log}'"),
        format!("echo \\> {log}"),
        // Nothing runs before it.
        format!("> {log}"),
    ] {
        assert_eq!(log_redirect(&chars(&command)), None, "{command}");
    }
}

#[cfg(unix)]
#[test]
fn only_a_plain_log_name_directly_in_the_temporary_directory_is_a_target() {
    let (log, resolved) = scratch("target");
    assert_eq!(log_target(&log), Some(resolved));
    let pid = std::process::id();
    for spelled in [
        format!("guard-sinklog-{pid}.log"),
        format!("/tmp/.guard-sinklog-{pid}.log"),
        format!("/tmp/guard-sinklog-{pid}.sh"),
        format!("/tmp/guard-sinklog-{pid}"),
        "/tmp/.log".to_owned(),
        format!("{log}/"),
        format!("{log}/."),
        format!("/tmp/missing-{pid}/x.log"),
        format!("{}/x.log", workspace("nested").display()),
        format!("/tmp/{}.log", "a".repeat(200)),
    ] {
        assert_eq!(log_target(&spelled), None, "{spelled}");
    }
}

#[cfg(unix)]
#[test]
fn a_link_already_at_the_log_name_is_never_written_through() {
    let (log, _) = scratch("link");
    let elsewhere = workspace("link-target").join("kept.log");
    std::fs::write(&elsewhere, "kept").unwrap();
    std::os::unix::fs::symlink(&elsewhere, &log).unwrap();
    assert_eq!(log_target(&log), None);
    std::fs::remove_file(&log).unwrap();

    std::fs::hard_link(&elsewhere, &log).unwrap();
    assert_eq!(log_target(&log), None);
    std::fs::remove_file(&log).unwrap();

    std::fs::write(&log, "old run").unwrap();
    assert!(log_target(&log).is_some());
    std::fs::remove_file(&log).unwrap();
}

#[cfg(unix)]
#[test]
fn a_scratch_log_after_a_list_or_a_pipe_is_refused() {
    let root = workspace("refused");
    let (log, _) = scratch("refused");
    for command in [
        // The shell writes only the last command's output to the file.
        format!("npm run lint && npm test > {log} 2>&1"),
        format!("npm test | tee notes > {log}"),
        format!("npm test < input.txt > {log}"),
        // Standard error goes to the terminal here, not to the file.
        format!("npm test 2>&1 > {log}"),
    ] {
        assert!(
            peel(&command, root.to_str().unwrap(), None, None, false).is_err(),
            "{command}"
        );
    }
}

#[cfg(unix)]
#[test]
fn a_write_into_the_workspace_is_left_to_the_redirect_review() {
    let root = workspace("inside");
    let command = format!("npm test > {}/out.log 2>&1", root.display());
    assert_eq!(log_redirect(&chars(&command)), None);
}

#[cfg(unix)]
#[test]
fn a_scratch_log_after_a_cd_into_a_sibling_root_is_refused() {
    // The sibling-root rejoin rebuilds its output without the peeled file,
    // so the log the command names would never be written.
    let home = workspace("sibling-home");
    let inside = home.join("app");
    let sibling = home.join("other");
    for directory in [&inside, &sibling] {
        std::fs::create_dir_all(directory.join(".git")).unwrap();
    }
    let (log, _) = scratch("sibling");
    for command in [
        format!("cd {} && npm test > {log} 2>&1", sibling.display()),
        format!(
            "cd {} && npm test 2>/dev/null | cut -f1 > {log} 2>&1",
            sibling.display()
        ),
    ] {
        assert!(
            peel(
                &command,
                inside.to_str().unwrap(),
                None,
                Some(home.to_str().unwrap()),
                false,
            )
            .is_err(),
            "{command}"
        );
    }
    std::fs::remove_dir_all(home).unwrap();
}

/// The sink starts from the workspace with its links resolved, so a session
/// opened through a link gets the same answer as one opened on the folder. A
/// command that enters a folder below the root runs whole in the sandbox,
/// which cannot write the log.
#[cfg(unix)]
#[test]
fn a_session_opened_through_a_link_saves_its_log_from_the_root_only() {
    let home = workspace("linked-home");
    let app = home.join("app");
    std::fs::create_dir_all(app.join("docs")).unwrap();
    std::fs::write(
        app.join("package.json"),
        r#"{"scripts":{"test":"vitest run"}}"#,
    )
    .unwrap();
    let link = home.join("link");
    std::os::unix::fs::symlink(&app, &link).unwrap();
    let (log, _) = scratch("linked");
    let writes = |command: &str, cwd: &Path| {
        let context = crate::pretool::PathContext {
            home_dir: home.to_str(),
            cwd: cwd.to_str(),
            ..Default::default()
        };
        super::sink_writes(command, context)
    };
    let plain = format!("npm test > {log} 2>&1");
    for cwd in [&app, &link] {
        for at_root in [plain.clone(), format!("cd {} && {plain}", link.display())] {
            assert!(writes(&at_root, cwd), "{at_root} from {}", cwd.display());
        }
        let below = format!("cd {}/docs && {plain}", link.display());
        assert!(!writes(&below, cwd), "{below} from {}", cwd.display());
    }
    std::fs::remove_dir_all(home).unwrap();
}

/// The file `npm test > SPELLED 2>&1` saves to, for a call from `inside`.
#[cfg(unix)]
fn nested(spelled: &str, inside: &Path, home: Option<&Path>) -> Option<PathBuf> {
    log_redirect_from(&chars(&format!("npm test > {spelled} 2>&1")), inside, home)
        .map(|(_, file, _)| file)
}

#[cfg(unix)]
#[test]
fn a_log_in_an_own_folder_below_the_temporary_one_is_peeled() {
    use std::os::unix::fs::PermissionsExt;
    let (inside, home) = (workspace("nested-app"), workspace("nested-home"));
    let folder = workspace("nested-run");
    let deeper = folder.join("logs");
    std::fs::create_dir(&deeper).unwrap();
    for folder in [&folder, &deeper] {
        std::fs::set_permissions(folder, std::fs::Permissions::from_mode(0o755)).unwrap();
        for name in ["run.log", "run.txt", "run.out"] {
            let file = folder.join(name);
            let spelled = file.to_str().unwrap();
            assert_eq!(nested(spelled, &inside, Some(&home)), Some(file.clone()));
            // A log of an earlier run is written over.
            std::fs::write(&file, "old run").unwrap();
            assert_eq!(nested(spelled, &inside, Some(&home)), Some(file.clone()));
        }
    }
    let command = format!("npm test > {}/run.log 2>&1", folder.display());
    let core = peel(
        &command,
        inside.to_str().unwrap(),
        None,
        Some(home.to_str().unwrap()),
        false,
    )
    .unwrap()
    .expect("the log is peeled");
    assert_eq!(core.core, "npm test");
    assert_eq!(core.output.unwrap().file, Some(folder.join("run.log")));
    for folder in [inside, home, folder] {
        std::fs::remove_dir_all(folder).unwrap();
    }
}

#[cfg(unix)]
#[test]
fn a_log_below_the_temporary_folder_reaches_no_project_link_or_shared_folder() {
    use std::os::unix::fs::PermissionsExt;
    let (inside, home) = (workspace("kept-app"), workspace("kept-home"));
    let folder = workspace("kept-run");
    let mode = |path: &Path, mode| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    mode(&folder, 0o755);
    let kept = |spelled: String| {
        assert_eq!(nested(&spelled, &inside, Some(&home)), None, "{spelled}");
    };
    // The workspace, the home folder and what holds either.
    kept(format!("{}/run.log", inside.display()));
    kept(format!("{}/run.log", home.display()));
    // No folder there, another kind of file, a hidden step or a step up.
    kept(format!("{}/missing/run.log", folder.display()));
    kept(format!("{}/run.sh", folder.display()));
    kept(format!("{}/run", folder.display()));
    std::fs::create_dir_all(folder.join(".cache")).unwrap();
    kept(format!("{}/.cache/run.log", folder.display()));
    kept(format!("{}/.cache/../run.log", folder.display()));
    // Without a home folder nothing says where the user's own files are.
    let plain = format!("{}/run.log", folder.display());
    assert!(nested(&plain, &inside, Some(&home)).is_some());
    assert_eq!(nested(&plain, &inside, None), None);
    // A link at the name, a second name for the file, a link on the way.
    let elsewhere = home.join("kept.log");
    std::fs::write(&elsewhere, "kept").unwrap();
    std::os::unix::fs::symlink(&elsewhere, folder.join("link.log")).unwrap();
    kept(format!("{}/link.log", folder.display()));
    std::fs::hard_link(&elsewhere, folder.join("twin.log")).unwrap();
    kept(format!("{}/twin.log", folder.display()));
    std::os::unix::fs::symlink(&home, folder.join("way")).unwrap();
    kept(format!("{}/way/run.log", folder.display()));
    // A repository's files are read by other commands.
    std::fs::create_dir_all(folder.join("app/.git")).unwrap();
    std::fs::create_dir_all(folder.join("app/docs")).unwrap();
    kept(format!("{}/app/requirements.txt", folder.display()));
    kept(format!("{}/app/docs/run.log", folder.display()));
    // So are those of a project that is no repository.
    for marker in ["pyproject.toml", "package.json"] {
        let project = folder.join(format!("plain-{marker}"));
        std::fs::create_dir_all(project.join("docs")).unwrap();
        let inner = format!("{}/docs/notes.txt", project.display());
        assert!(nested(&inner, &inside, Some(&home)).is_some());
        std::fs::write(project.join(marker), "").unwrap();
        kept(inner);
        kept(format!("{}/requirements.txt", project.display()));
    }
    // A name the shell reads as a folder is no file to write.
    kept(format!("{plain}/"));
    kept(format!("{plain}/."));
    // Another account could swap a file in a folder it can change.
    mode(&folder, 0o777);
    kept(plain);
    for folder in [inside, home, folder] {
        std::fs::remove_dir_all(folder).unwrap();
    }
}
