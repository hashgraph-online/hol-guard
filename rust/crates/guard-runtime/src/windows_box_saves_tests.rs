//! A saved output replaces only what may be lost, asked right before the run.
use super::super::super::files_tests::{run_wide, wide};
use super::super::super::tests::{Act, Bench};
use super::super::super::*;
use super::stamped;
use crate::hook_env_stamp::{current_environment, environment_from};

const SAVED: [Act<'static>; 2] = [Act::Print("first line"), Act::Print("last")];

#[test]
fn content_that_came_after_the_plan_starts_nothing() {
    let bench = Bench::new(true);
    let Some(tool) = bench.program("tool", &SAVED) else {
        return;
    };
    let text = format!("mkdir -p made && {tool} > run.log; echo done");
    let planned = wide(&bench, &text);
    let argv: Vec<String> =
        serde_json::from_value(planned["value"]["box"]["argv"].clone()).unwrap();
    bench.put("run.log", "came since");
    assert!(!bench.asks(&text));
    let ended = bench.start(&request(&argv[2..]).unwrap());
    let refusal = ended.result.expect_err(&text);
    assert!(refusal.again, "{}", refusal.message);
    assert_eq!((ended.stdout.as_str(), ended.stderr.as_str()), ("", ""));
    assert_eq!(bench.has("run.log").as_deref(), Some("came since"));
    assert!(!bench.workspace.path().join("made").exists());
    assert!(bench.asks(&text));
    bench.untouched();
}

/// The ignore rule names both files. Only `kept.log` is tracked, so only
/// `run.log` is disposable.
#[test]
fn an_ignored_file_is_replaced_and_a_tracked_one_is_kept() {
    // Git may answer slowly while the other tests run.
    let _host = guard_command::pretool::windows_container::answering(true);
    let bench = Bench::new(true);
    let Some(tool) = bench.program("tool", &SAVED) else {
        return;
    };
    bench.put(".gitignore", "*.log\n");
    for name in ["run.log", "kept.log"] {
        bench.put(name, "older and longer than the new text");
    }
    let git = |arguments: &[&str]| {
        let mut command = std::process::Command::new("git");
        command.args(arguments).current_dir(bench.workspace.path());
        // A test run started by Git names that repository's files here.
        for (name, _) in std::env::vars_os() {
            if name
                .to_ascii_uppercase()
                .to_string_lossy()
                .starts_with("GIT_")
            {
                command.env_remove(name);
            }
        }
        assert!(command.status().unwrap().success(), "{arguments:?}");
    };
    git(&["init", "--quiet"]);
    git(&["add", "--force", "kept.log"]);
    // The home folder the check itself reads, wherever this session keeps it.
    // A session whose names disagree on it has none, and saves nothing.
    let Some(home) = stamped(&current_environment()).unwrap().home else {
        eprintln!("skipped: this session has no one home folder");
        return;
    };
    let home = canonical(Path::new(&home)).unwrap();
    let start = |file: &str| {
        let mut input = bench.input(&format!("{tool} > {file}; echo done"));
        input["home"] = json!(home);
        input["boxed"] = json!(true);
        let planned = crate::windows_workspace::prepare(&input);
        let argv = planned["value"]["box"]["argv"].clone();
        let argv: Vec<String> = serde_json::from_value(argv).unwrap();
        bench.start(&request(&argv[2..]).unwrap()).result
    };
    let ended = start("run.log").map_err(|refusal| refusal.message);
    assert_eq!(ended, Ok(0));
    let saved = bench.has("run.log").unwrap().replace("\r\n", "\n");
    assert_eq!(saved, "first line\nlast\n");
    assert!(start("kept.log").is_err());
    let kept = bench.has("kept.log");
    assert_eq!(kept.as_deref(), Some("older and longer than the new text"));
}

/// Without a repository to ask, content counts as work. A list that first
/// removes the file has said that it may go.
#[test]
fn a_file_outside_any_repository_is_kept() {
    let bench = Bench::new(true);
    let Some(tool) = bench.program("tool", &SAVED) else {
        return;
    };
    bench.put("run.log", "older");
    let text = format!("{tool} > run.log; echo done");
    let planned = wide(&bench, &text);
    let argv: Vec<String> =
        serde_json::from_value(planned["value"]["box"]["argv"].clone()).unwrap();
    assert!(bench.start(&request(&argv[2..]).unwrap()).result.is_err());
    assert_eq!(bench.has("run.log").as_deref(), Some("older"));
    let text = format!("rm -f run.log; {tool} > run.log; echo done");
    let (stdout, _, status) = run_wide(&bench, &text);
    assert_eq!((stdout.as_str(), status), ("done\n", 0), "removed first");
    let saved = bench.has("run.log").unwrap().replace("\r\n", "\n");
    assert_eq!(saved, "first line\nlast\n");
}

#[test]
fn the_profile_is_the_home_folder_only_when_none_is_set() {
    let home = |variables: &[(&str, &str)]| {
        let given = variables
            .iter()
            .map(|(name, value)| ((*name).into(), (*value).into()));
        let environment = stamped(&environment_from(given)).unwrap();
        (environment.path, environment.home)
    };
    let (path, profile) = ("C:\\tools", "C:\\Users\\a");
    let found = home(&[("Path", path), ("UserProfile", profile)]);
    assert_eq!(found, (path.to_owned(), Some(profile.to_owned())));
    let found = home(&[("PATH", path), ("USERPROFILE", profile), ("HOME", "D:\\b")]);
    assert_eq!(found, (path.to_owned(), Some("D:\\b".to_owned())));
}
