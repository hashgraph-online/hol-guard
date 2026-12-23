use super::*;

struct Fixture {
    root: PathBuf,
    workspace: PathBuf,
    home: PathBuf,
    guard_home: PathBuf,
}

impl Fixture {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir()
            .join(format!("guard-prompt-reads-{}-{name}", std::process::id()))
            .canonicalize()
            .unwrap_or_else(|_| {
                let path = std::env::temp_dir()
                    .join(format!("guard-prompt-reads-{}-{name}", std::process::id()));
                std::fs::create_dir_all(&path).unwrap();
                path.canonicalize().unwrap()
            });
        let _ = std::fs::remove_dir_all(&root);
        let workspace = root.join("work/app");
        let home = root.join("home");
        let guard_home = home.join("guard-state");
        for directory in [
            &workspace,
            &root.join("data/run-1"),
            &home.join("datasets"),
            &home.join(".config/tool"),
            &guard_home,
        ] {
            std::fs::create_dir_all(directory).unwrap();
        }
        std::fs::write(root.join("data/report.csv"), "a,b\n").unwrap();
        std::fs::write(root.join("data/.env"), "PLACEHOLDER=1\n").unwrap();
        std::fs::write(root.join("data/deploy.key"), "placeholder\n").unwrap();
        std::fs::write(workspace.join("main.py"), "print(1)\n").unwrap();
        Self {
            root: root.canonicalize().unwrap(),
            workspace: workspace.canonicalize().unwrap(),
            home: home.canonicalize().unwrap(),
            guard_home: guard_home.canonicalize().unwrap(),
        }
    }

    fn roots(&self, prompt: &str) -> Vec<PathBuf> {
        roots_in(
            prompt,
            &self.workspace,
            Some(&self.home),
            Some(&self.guard_home),
        )
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[test]
fn a_path_the_user_writes_is_granted_once_and_canonical() {
    let fixture = Fixture::new("written");
    let data = fixture.root.join("data");
    let prompt = format!(
        "Compare `{}/report.csv` with ({}/run-1), then ~/datasets. Also {}/report.csv.",
        data.display(),
        data.display(),
        data.display()
    );
    assert_eq!(
        fixture.roots(&prompt),
        vec![
            data.join("report.csv"),
            data.join("run-1"),
            fixture.home.join("datasets"),
        ]
    );
}

#[test]
fn the_secret_class_and_unsafe_roots_are_never_granted() {
    let fixture = Fixture::new("refused");
    let data = fixture.root.join("data");
    for written in [
        // Secret class.
        format!("{}/.env", data.display()),
        format!("{}/deploy.key", data.display()),
        "~/.config/tool".to_owned(),
        // The Guard home and the home folder itself.
        fixture.guard_home.display().to_string(),
        "~/".to_owned(),
        fixture.home.display().to_string(),
        // Filesystem and temporary roots.
        "/".to_owned(),
        "/tmp".to_owned(),
        // The workspace, inside it, and above it.
        fixture.workspace.display().to_string(),
        format!("{}/main.py", fixture.workspace.display()),
        fixture.workspace.parent().unwrap().display().to_string(),
        // A climb, a missing path, and a relative path.
        format!("{}/data/../data/report.csv", fixture.root.display()),
        format!("{}/data/missing.csv", fixture.root.display()),
        "data/report.csv".to_owned(),
        // Another user's home by `~name`.
        "~nobody/data".to_owned(),
    ] {
        assert_eq!(
            fixture.roots(&format!("look at {written}")),
            Vec::<PathBuf>::new(),
            "{written}"
        );
    }
}

#[test]
fn a_link_to_a_hidden_directory_is_refused_by_where_it_leads() {
    let fixture = Fixture::new("linked");
    let link = fixture.root.join("data/tool-settings");
    std::os::unix::fs::symlink(fixture.home.join(".config/tool"), &link).unwrap();
    assert!(fixture
        .roots(&format!("read {}", link.display()))
        .is_empty());
}

#[test]
fn grants_belong_to_one_session_and_keep_the_newest() {
    let fixture = Fixture::new("stored");
    let data = fixture.root.join("data");
    let first = vec![data.join("report.csv")];
    record(&fixture.guard_home, "claude-code", "session-a", &first).unwrap();
    assert_eq!(
        granted(&fixture.guard_home, "claude-code", "session-a"),
        first
    );
    assert!(granted(&fixture.guard_home, "claude-code", "session-b").is_empty());
    assert!(granted(&fixture.guard_home, "codex", "session-a").is_empty());
    let many: Vec<PathBuf> = (0..MAX_ROOTS + 2)
        .map(|index| data.join(format!("run-{index}")))
        .collect();
    record(&fixture.guard_home, "claude-code", "session-a", &many).unwrap();
    let kept = granted(&fixture.guard_home, "claude-code", "session-a");
    assert_eq!(kept.len(), MAX_ROOTS);
    assert_eq!(kept.last(), many.last());
    assert!(!kept.contains(&first[0]));
}

#[test]
fn a_damaged_shared_or_expired_grant_file_grants_nothing() {
    use std::os::unix::fs::PermissionsExt;
    let fixture = Fixture::new("damaged");
    let root = vec![fixture.root.join("data/report.csv")];
    record(&fixture.guard_home, "omp", "s", &root).unwrap();
    let path = grant_path(&fixture.guard_home, "omp", "s").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
    assert!(granted(&fixture.guard_home, "omp", "s").is_empty());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(granted(&fixture.guard_home, "omp", "s"), root);
    let expired = serde_json::json!({
        "schema": SCHEMA,
        "recorded_unix": now() - MAX_AGE_SECONDS - 1,
        "roots": root,
    });
    std::fs::write(&path, expired.to_string()).unwrap();
    assert!(granted(&fixture.guard_home, "omp", "s").is_empty());
    std::fs::write(&path, "{not json").unwrap();
    assert!(granted(&fixture.guard_home, "omp", "s").is_empty());
    assert!(grant_path(&fixture.guard_home, "omp", "").is_none());
    assert!(record(&fixture.guard_home, "omp", &"x".repeat(300), &root).is_err());
}
