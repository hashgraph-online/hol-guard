use std::fs;
use std::path::Path;

use super::*;
use crate::command_model::parse_shell_command;

fn entry(path: &Path, size: u64) -> DownloadRecord {
    DownloadRecord {
        path: path.to_path_buf(),
        name: "setup-tool.pkg".to_owned(),
        site: Some("https://files.example.test".to_owned()),
        kind: "program".to_owned(),
        size,
        by_name: false,
    }
}

fn setup() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("guard");
    let work = root.path().join("work");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&work).unwrap();
    let file = work.join("setup-tool.pkg");
    fs::write(&file, b"payload").unwrap();
    record(&home, &entry(&file, 7)).unwrap();
    (root, home, work)
}

fn found(home: &Path, work: &Path, command: &str) -> Option<DownloadRecord> {
    let parsed = parse_shell_command(
        command,
        Some(work),
        None,
        "posix",
        "shell_string",
        "guard-shell",
        true,
    );
    segment_download(home, Some(work), &parsed.segments)
}

#[test]
fn running_or_opening_a_downloaded_file_names_where_it_came_from() {
    let (_root, home, work) = setup();
    for command in [
        "./setup-tool.pkg",
        "open setup-tool.pkg",
        "sh ./setup-tool.pkg",
        "installer -pkg setup-tool.pkg -target /",
    ] {
        let record = found(&home, &work, command).unwrap_or_else(|| panic!("{command}"));
        assert_eq!(
            record.provenance(),
            "setup-tool.pkg is a program the browser downloaded from files.example.test."
        );
    }
}

#[test]
fn python_running_a_downloaded_module_by_name_names_where_it_came_from() {
    let (_root, home, work) = setup();
    fs::create_dir_all(work.join("setup_pkg")).unwrap();
    for file in [
        "setup_tool.py",
        "setup_pkg/__main__.py",
        "setup_pkg/__init__.py",
    ] {
        let path = work.join(file);
        fs::write(&path, b"x").unwrap();
        record(&home, &entry(&path, 1)).unwrap();
    }
    for command in [
        "python3 -m setup_tool",
        "python3 -msetup_tool",
        "python3 -W ignore -m setup_pkg",
        "python -m setup_pkg.inner",
    ] {
        assert!(found(&home, &work, command).is_some(), "{command}");
    }
    for command in ["python3 -m other_tool", "python3 -c 'pass' -m setup_tool"] {
        assert_eq!(found(&home, &work, command), None, "{command}");
    }
}

#[test]
fn reading_a_downloaded_file_or_running_another_names_nothing() {
    let (_root, home, work) = setup();
    fs::write(work.join("other.sh"), b"x").unwrap();
    for command in [
        "cat setup-tool.pkg",
        "ls -l setup-tool.pkg",
        "sh ./other.sh",
    ] {
        assert_eq!(found(&home, &work, command), None, "{command}");
    }
}

#[test]
fn an_interpreter_runs_only_its_script_and_a_syntax_check_runs_nothing() {
    let (_root, home, work) = setup();
    fs::write(work.join("other.sh"), b"x").unwrap();
    for command in [
        "sh ./other.sh setup-tool.pkg",
        "sh -n setup-tool.pkg",
        "python3 -c 'print(1)' setup-tool.pkg",
    ] {
        assert_eq!(found(&home, &work, command), None, "{command}");
    }
    assert!(found(&home, &work, "bash -x -- setup-tool.pkg").is_some());
    // Perl's -n runs the script over its input, and an option value is not the script.
    for command in [
        "perl -n setup-tool.pkg",
        "python3 -W ignore setup-tool.pkg",
        "bash -o pipefail setup-tool.pkg",
        "node -r ./setup-tool.pkg other.cjs",
        "node --require=./setup-tool.pkg other.cjs",
        "node -e 0 -r ./setup-tool.pkg",
        "node --check -r ./setup-tool.pkg other.cjs",
    ] {
        assert!(found(&home, &work, command).is_some(), "{command}");
    }
    // A Ruby syntax check runs no preload, and -C moves where Ruby reads a relative name.
    for command in [
        "ruby -r ./setup-tool.pkg -c main.rb",
        "ruby -r ./setup-tool.pkg -C elsewhere main.rb",
    ] {
        assert_eq!(found(&home, &work, command), None, "{command}");
    }
}

#[test]
fn a_cd_before_the_run_moves_where_a_relative_name_is_read() {
    let (_root, home, work) = setup();
    let elsewhere = work.join("elsewhere");
    fs::create_dir_all(&elsewhere).unwrap();
    fs::write(elsewhere.join("setup-tool.pkg"), b"payload").unwrap();
    assert_eq!(
        found(&home, &work, "cd elsewhere && open setup-tool.pkg"),
        None
    );
    assert!(found(&home, &elsewhere, "cd .. && open setup-tool.pkg").is_some());
    let unknown = "cd \"$OLDPWD\" && open setup-tool.pkg";
    let guessed = found(&home, &elsewhere, unknown).expect(unknown);
    assert!(guessed.by_name && guessed.provenance().contains("could not tell"));
    let known = found(&home, &elsewhere, "cd .. && open setup-tool.pkg").unwrap();
    assert!(!known.by_name && !known.provenance().contains("could not tell"));
    // A `cd` in a pipeline leaves the shell where it was; an expanded absolute target is unknown.
    for command in [
        "cd elsewhere | cat; open setup-tool.pkg",
        "cd \"/$BUCKET\" && open setup-tool.pkg",
    ] {
        assert!(found(&home, &work, command).is_some(), "{command}");
    }
    // The last part of a pipeline may run in the shell itself, so the folder becomes unknown.
    let last = "true | cd ..; open setup-tool.pkg";
    assert!(found(&home, &elsewhere, last).is_some(), "{last}");
}

#[test]
fn downloads_recorded_together_are_all_kept() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().to_path_buf();
    let writers: Vec<_> = (0..8)
        .map(|index| {
            let home = home.clone();
            std::thread::spawn(move || {
                record(&home, &entry(&home.join(format!("file-{index}")), 1)).unwrap();
            })
        })
        .collect();
    for writer in writers {
        writer.join().unwrap();
    }
    assert_eq!(read(&home).len(), 8);
}

#[test]
fn a_file_replaced_since_the_download_is_not_the_download() {
    let (_root, home, work) = setup();
    fs::write(work.join("setup-tool.pkg"), b"a different payload").unwrap();
    assert_eq!(found(&home, &work, "open setup-tool.pkg"), None);
}

#[test]
fn the_ledger_keeps_one_record_per_path_and_drops_the_oldest() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path();
    for index in 0..(MAX_ENTRIES + 3) {
        let path = home.join(format!("file-{index}"));
        record(home, &entry(&path, 1)).unwrap();
        record(home, &entry(&path, 1)).unwrap();
    }
    let kept = read(home);
    assert_eq!(kept.len(), MAX_ENTRIES);
    assert_eq!(kept[0].path, home.join("file-3"));
}

#[test]
fn a_site_filling_the_ledger_drops_its_own_records_not_another_sites() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path();
    let kept_file = home.join("setup-tool.pkg");
    fs::write(&kept_file, b"x").unwrap();
    record(home, &entry(&kept_file, 1)).unwrap();
    for index in 0..(MAX_ENTRIES + 3) {
        let path = home.join(format!("flood-{index}"));
        fs::write(&path, b"x").unwrap();
        let flood = DownloadRecord {
            site: Some("https://other.example.test".to_owned()),
            ..entry(&path, 1)
        };
        record(home, &flood).unwrap();
    }
    let kept = read(home);
    assert_eq!(kept.len(), MAX_ENTRIES);
    assert_eq!(kept[0].path, kept_file);
    assert_eq!(kept[1].path, home.join("flood-4"));
    assert!(find(home, &kept_file).is_some());
}

#[test]
fn without_a_ledger_nothing_is_read() {
    let root = tempfile::tempdir().unwrap();
    let parsed = parse_shell_command(
        "open setup-tool.pkg",
        Some(root.path()),
        None,
        "posix",
        "shell_string",
        "guard-shell",
        true,
    );
    assert_eq!(
        segment_download(root.path(), Some(root.path()), &parsed.segments),
        None
    );
}

struct Host;

impl crate::codex_output_env::InspectionHost for Host {
    fn env(&self, _: &str) -> Option<String> {
        None
    }
    fn git_executable(&self) -> Option<String> {
        None
    }
    fn git_safety(
        &self,
        _: crate::codex_output_env::GitCheck,
        _: Option<&str>,
        _: &[String],
    ) -> bool {
        false
    }
    fn git_binary_trusted(&self, _: &str, _: &str) -> bool {
        false
    }
}

fn shell_card(home: &Path, work: &Path, command: &str) -> Option<(String, String)> {
    use crate::sfrs_shell_classifier::{classify_shell_tool_action_request, ShellClassifyInputs};
    let host = Host;
    let work_text = work.to_string_lossy().into_owned();
    let ctx = crate::codex_output_env::Ctx::new(&host, &work_text, "/nonexistent-home");
    let inputs = ShellClassifyInputs {
        tool_name: "Bash",
        normalized_tool_name: "bash",
        command_text: command,
        cwd: Some(work),
        home_dir: Some(Path::new("/nonexistent-home")),
        canonical_command: None,
        raw_command_text: None,
        execution_context: None,
        raw_execution_context: None,
        native_evaluation: None,
        controls: None,
        ctx: &ctx,
    };
    crate::browser_guard_origin::tests::with_guard_home(home, || {
        classify_shell_tool_action_request(&inputs)
    })
    .expect("classified")
    .map(|found| (found.action_class, found.reason))
}

#[test]
fn the_shell_card_for_a_downloaded_program_says_where_it_came_from() {
    let (_root, home, work) = setup();
    let (class, reason) = shell_card(&home, &work, "open setup-tool.pkg").expect("reviewed");
    assert_eq!(class, "local script execution shell command");
    assert!(
        reason.ends_with(
            "setup-tool.pkg is a program the browser downloaded from files.example.test."
        ),
        "{reason}"
    );
}

#[test]
fn opening_a_file_the_browser_did_not_download_is_unchanged() {
    let (_root, home, work) = setup();
    fs::write(work.join("notes.txt"), b"x").unwrap();
    let card = shell_card(&home, &work, "open notes.txt");
    assert!(
        card.as_ref()
            .is_none_or(|(_, reason)| !reason.contains("downloaded")),
        "{card:?}"
    );
}
