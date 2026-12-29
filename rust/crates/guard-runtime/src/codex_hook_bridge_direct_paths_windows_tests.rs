use super::{resolved_directory, settled};
use crate::codex_hook_bridge_direct::{bounded_direct_request, direct_request, CODEX};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::time::Duration;

const PAYLOAD: &str = r#"{"hook_event_name":"PreToolUse","tool_name":"Bash"}"#;

struct Homes(PathBuf);

impl Drop for Homes {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn homes(name: &str) -> (Homes, String, String) {
    let root = std::env::temp_dir().join(format!(
        "hol-guard-direct-paths-{name}-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(root.join("user").join(".hol-guard")).unwrap();
    let home = settled(&root.join("user")).unwrap();
    let guard_home = home.join(".hol-guard");
    let text = |path: &Path| path.to_str().unwrap().to_owned();
    (Homes(root), text(&home), text(&guard_home))
}

fn encoded(text: &str) -> String {
    text.bytes().map(|byte| format!("%{byte:02X}")).collect()
}

fn built(guard_home: &str, query: &str) -> Option<Value> {
    let budget = Duration::from_millis(400);
    direct_request(CODEX, Path::new(guard_home), query, PAYLOAD, budget)
        .map(|bytes| serde_json::from_slice(&bytes).unwrap())
}

#[test]
fn a_hook_names_its_homes_without_the_prefix_windows_adds() {
    let (_root, home, guard_home) = homes("request");
    assert!(!home.starts_with(r"\\?\"), "{home}");
    let query = format!(
        "guard-home={}&home={}",
        encoded(&guard_home),
        encoded(&home)
    );
    let request = built(&guard_home, &query).expect("the resident is asked");
    assert_eq!(request["request"]["guard_home"], guard_home.as_str());
    assert_eq!(request["request"]["home_dir"], home.as_str());
}

#[test]
fn a_bounded_hook_is_asked_under_the_configured_home() {
    let (_root, _home, guard_home) = homes("bounded");
    let budget = Duration::from_millis(400);
    assert!(bounded_direct_request("devin", Path::new(&guard_home), PAYLOAD, budget).is_some());
}

#[test]
fn a_home_the_daemon_would_not_keep_is_left_to_it() {
    let (root, home, guard_home) = homes("refused");
    let outside = settled(&root.0).unwrap();
    let given = encoded(&guard_home);
    for query in [
        format!("home={}", encoded(&home)),
        format!("guard-home={}", encoded(&home)),
        format!(
            "guard-home={given}&home={}",
            encoded(outside.to_str().unwrap())
        ),
        format!("guard-home={given}&home={}%5Cmissing", encoded(&home)),
        format!("guard-home={given}&home=user"),
    ] {
        assert_eq!(built(&guard_home, &query), None, "{query}");
    }
}

#[test]
fn a_path_without_its_own_drive_is_not_resolved() {
    for value in [
        r"\Windows",
        "/Windows",
        "C:Windows",
        r"\\?\C:\Windows",
        "~",
        "",
    ] {
        assert_eq!(resolved_directory(value), None, "{value}");
    }
}
