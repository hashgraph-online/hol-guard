use super::*;

struct Fixture {
    root: PathBuf,
    workspace: PathBuf,
    home: PathBuf,
    guard_home: PathBuf,
}

impl Fixture {
    fn new(name: &str) -> Self {
        let root =
            std::env::temp_dir().join(format!("guard-root-grant-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let home = root.join("home");
        let workspace = home.join("work/app");
        let guard_home = home.join("guard-state");
        for directory in [
            &workspace,
            &home.join("datasets/run-1"),
            &home.join(".config/tool"),
            &root.join("outside"),
            &guard_home,
        ] {
            std::fs::create_dir_all(directory).unwrap();
        }
        std::fs::write(home.join("datasets/report.csv"), "a,b\n").unwrap();
        std::fs::write(home.join("datasets/deploy.key"), "placeholder\n").unwrap();
        std::fs::write(root.join("outside/notes.txt"), "n\n").unwrap();
        Self {
            root: root.canonicalize().unwrap(),
            workspace: workspace.canonicalize().unwrap(),
            home: home.canonicalize().unwrap(),
            guard_home: guard_home.canonicalize().unwrap(),
        }
    }

    fn candidates(&self, command: &str) -> Vec<String> {
        candidates(command, &self.workspace, &self.home, &self.guard_home)
    }

    fn text(&self, path: &str) -> String {
        self.home.join(path).to_str().unwrap().to_owned()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[test]
fn a_named_file_or_folder_under_home_proposes_its_folder_once() {
    let fixture = Fixture::new("named");
    let datasets = fixture.home.join("datasets");
    let command = format!(
        "wc -l {}/report.csv {}/run-1 && cat ~/datasets/report.csv",
        datasets.display(),
        datasets.display()
    );
    assert_eq!(
        fixture.candidates(&command),
        vec![fixture.text("datasets"), fixture.text("datasets/run-1")]
    );
}

#[test]
fn folders_outside_home_hidden_secret_or_guard_owned_are_never_proposed() {
    let fixture = Fixture::new("refused");
    let command = format!(
        "cat {}/outside/notes.txt ~/.config/tool ~/guard-state {}/work/app/main.py ~/datasets/deploy.key",
        fixture.root.display(),
        fixture.home.display()
    );
    assert!(fixture.candidates(&command).is_empty());
}

#[test]
fn at_most_eight_folders_are_proposed() {
    let fixture = Fixture::new("capped");
    let mut command = String::from("ls");
    for index in 0..12 {
        let folder = fixture.home.join(format!("set-{index}"));
        std::fs::create_dir_all(&folder).unwrap();
        command.push_str(&format!(" {}", folder.display()));
    }
    assert_eq!(fixture.candidates(&command).len(), MAX_ROOTS);
}

#[test]
fn a_grant_is_bound_to_its_harness_workspace_and_folder() {
    let id = artifact_id("codex", "/work/a", "/home/u/data");
    assert!(id.starts_with("codex:contained-root:"));
    assert_eq!(id.len(), "codex:contained-root:".len() + 64);
    assert_eq!(id, artifact_id("codex", "/work/a", "/home/u/data"));
    assert_ne!(id, artifact_id("claude-code", "/work/a", "/home/u/data"));
    assert_ne!(id, artifact_id("codex", "/work/b", "/home/u/data"));
    assert_ne!(id, artifact_id("codex", "/work/a", "/home/u/other"));
    assert!(artifact_hash("/work/a", "/home/u/data").starts_with("contained-root-v1:"));
}

#[test]
fn the_proposal_is_an_artifact_scoped_folder_read_review() {
    let fixture = Fixture::new("proposal");
    let workspace = fixture.workspace.to_str().unwrap();
    let root = fixture.text("datasets");
    let request = proposal_request(
        "codex",
        workspace,
        &root,
        &fixture.home,
        "req-1",
        "http://center.invalid/",
    );
    assert_eq!(request["artifact_type"], "file_read_request");
    assert_eq!(request["recommended_scope"], "artifact");
    assert_eq!(request["artifact_name"], "~/datasets");
    assert_eq!(
        request["approval_url"],
        "http://center.invalid/requests/req-1"
    );
    assert_eq!(
        request["artifact_id"],
        artifact_id("codex", workspace, &root)
    );
    assert_eq!(request["workspace"], workspace);
}

#[test]
fn a_receipt_grants_only_a_well_formed_list() {
    let receipt = |value: Value| {
        let mut map = serde_json::Map::new();
        map.insert(ROOTS_FIELD.to_owned(), value);
        map
    };
    assert_eq!(
        granted_in(&receipt(json!(["/home/u/data"]))),
        vec!["/home/u/data".to_owned()]
    );
    assert!(granted_in(&receipt(json!(["/home/u/data", "relative"]))).is_empty());
    assert!(granted_in(&receipt(json!(["/home/u/data", 3]))).is_empty());
    assert!(granted_in(&receipt(json!("/home/u/data"))).is_empty());
    assert!(granted_in(&serde_json::Map::new()).is_empty());
    let many: Vec<String> = (0..9).map(|index| format!("/home/u/{index}")).collect();
    assert!(granted_in(&receipt(json!(many))).is_empty());
}
