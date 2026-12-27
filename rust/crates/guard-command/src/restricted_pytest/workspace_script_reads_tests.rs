use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

struct Session {
    root: PathBuf,
}

impl Session {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/session-home-script-reads")
            .join(format!(
                "run-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
        std::fs::create_dir_all(root.join("home/projects/app")).unwrap();
        std::fs::create_dir_all(root.join("home/.agents/skills/review/scripts")).unwrap();
        std::fs::write(
            root.join("home/.agents/skills/review/scripts/check.sh"),
            "echo checked\n",
        )
        .unwrap();
        Self {
            root: root.canonicalize().unwrap(),
        }
    }

    fn home(&self) -> PathBuf {
        self.root.join("home")
    }

    fn script(&self) -> PathBuf {
        self.home().join(".agents/skills/review/scripts/check.sh")
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[test]
fn the_plan_check_grants_a_home_skill_script_under_the_session_home() {
    let session = Session::new();
    let workspace = session.home().join("projects/app");
    let command = format!("bash {}", session.script().display());
    assert_eq!(
        workspace_script_reads(&command, &workspace, Some(&session.home())),
        Some(vec![session.script()])
    );
}

#[test]
fn without_the_session_home_the_plan_check_grants_no_home_skill_script() {
    let session = Session::new();
    let workspace = session.home().join("projects/app");
    let command = format!("bash {}", session.script().display());
    assert_ne!(
        workspace_script_reads(&command, &workspace, None),
        Some(vec![session.script()])
    );
}

#[test]
fn the_operation_answers_with_the_reads_the_plan_check_grants() {
    let session = Session::new();
    let workspace = session.home().join("projects/app");
    let ask = |input: Value| evaluate("workspace_script_reads", &input).unwrap();
    let named = json!({
        "command_text": format!("bash {}", session.script().display()),
        "workspace": workspace,
        "home": session.home(),
        "search_path": "/usr/bin:/bin",
    });
    assert_eq!(ask(named), json!({ "value": [session.script()] }));
    let malformed = ask(json!({ "command_text": "ls" }));
    assert!(malformed.get("value").is_none(), "{malformed}");
}
