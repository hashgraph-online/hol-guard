use super::{reported, scope, trusted_library_path, COMMAND_DIRECTORY_FIELD};
use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};

struct Home(PathBuf);

impl Home {
    fn new(label: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "guard-git-session-directory-{label}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("home")).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        let home = Self(fs::canonicalize(root).unwrap());
        for folder in [".local/lib", "work/app/src", "work/app/lib", "work/lib"] {
            home.folder(folder);
        }
        home
    }

    fn path(&self) -> PathBuf {
        self.0.join("home")
    }

    fn at(&self, name: &str) -> PathBuf {
        self.path().join(name)
    }

    fn folder(&self, name: &str) {
        let folder = self.at(name);
        fs::create_dir_all(&folder).unwrap();
        for folder in folder.ancestors().take_while(|path| *path != self.0) {
            fs::set_permissions(folder, fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    /// The answer for `entry`, judged from `cwd` during a call from `session`.
    fn trusts(&self, entry: &Path, session: &Path, cwd: &Path) -> bool {
        let _scope = scope(&call(session), session.to_str());
        trusted_library_path(entry.to_str().unwrap(), &self.path(), cwd)
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn call(cwd: &Path) -> Value {
    json!({"cwd": cwd.to_str(), "tool_input": {"command": "cd .. && git log"}})
}

#[test]
fn a_library_folder_in_home_is_trusted_from_home_for_a_session_elsewhere() {
    let home = Home::new("elsewhere");
    let library = home.at(".local/lib");
    assert!(home.trusts(&library, &home.at("work/app"), &home.path()));
    assert!(home.trusts(&library, &home.at("work/app/src"), &home.path()));
    // Without a session the judged folder alone decides, as it did before.
    let library = library.to_str().unwrap();
    assert!(!trusted_library_path(library, &home.path(), &home.path()));
    assert!(trusted_library_path(
        library,
        &home.path(),
        &home.at("work")
    ));
}

#[test]
fn a_session_in_home_keeps_the_answer_of_the_judged_folder() {
    let home = Home::new("in-home");
    let library = home.at(".local/lib");
    assert!(!home.trusts(&library, &home.path(), &home.path()));
    let link = home.0.join("home-link");
    symlink(home.path(), &link).unwrap();
    assert!(!home.trusts(&library, &link, &home.path()));
    assert!(!home.trusts(&library, &link, &link));
}

#[test]
fn only_home_itself_is_judged_from_the_session() {
    let home = Home::new("only-home");
    let session = home.at("work/app");
    // A parent of home, and a folder between home and the session.
    assert!(!home.trusts(&home.at(".local/lib"), &session, &home.0));
    assert!(!home.trusts(&home.at("work/lib"), &session, &home.at("work")));
    assert!(home.trusts(&home.at("work/lib"), &session, &home.path()));
}

#[test]
fn a_library_folder_in_the_session_workspace_stays_untrusted() {
    let home = Home::new("workspace");
    let library = home.at("work/app/lib");
    let session = home.at("work/app");
    assert!(!home.trusts(&library, &session, &home.path()));
    // The session reached through a link, and the entry through that link.
    let link = home.at("app-link");
    symlink(&session, &link).unwrap();
    assert!(!home.trusts(&library, &link, &home.path()));
    assert!(!home.trusts(&link.join("lib"), &link, &home.path()));
    assert!(!home.trusts(&link.join("lib"), &session, &home.path()));
    // A session in a subfolder still owns the checkout around it.
    fs::create_dir_all(session.join(".git")).unwrap();
    assert!(!home.trusts(&library, &home.at("work/app/src"), &home.path()));
    let source = home.at("source-link");
    symlink(home.at("work/app/src"), &source).unwrap();
    assert!(!home.trusts(&library, &source, &home.path()));
    assert!(home.trusts(&home.at(".local/lib"), &session, &home.path()));
}

#[test]
fn the_other_tests_of_an_entry_stay() {
    let home = Home::new("other-tests");
    let session = home.at("work/app");
    let library = home.at(".local/lib");
    assert!(!home.trusts(&home.path(), &session, &home.path()));
    assert!(!home.trusts(&home.at("missing"), &session, &home.path()));
    assert!(!home.trusts(Path::new(".local/lib"), &session, &home.path()));
    let linked = home.at("linked-lib");
    symlink(&library, &linked).unwrap();
    assert!(!home.trusts(&linked, &session, &home.path()));
    // Every entry of the list has to pass.
    let both = format!(
        "{}:{}",
        library.display(),
        home.at("work/app/lib").display()
    );
    assert!(!home.trusts(Path::new(&both), &session, &home.path()));
    fs::set_permissions(&library, fs::Permissions::from_mode(0o775)).unwrap();
    assert!(!home.trusts(&library, &session, &home.path()));
}

#[test]
fn only_the_folder_the_hook_reported_counts() {
    let home = Home::new("reported");
    let session = home.at("work/app");
    let cwd = session.to_str();
    assert_eq!(reported(&call(&session), cwd), Some(session.clone()));
    assert_eq!(reported(&call(&session), None), None);
    assert_eq!(reported(&call(Path::new("work/app")), cwd), None);
    assert_eq!(reported(&json!({"tool_input": {}}), cwd), None);
    // The judged folder is not the one the hook reported.
    assert_eq!(reported(&call(&home.path()), cwd), None);
    for container in ["tool_input", "toolInput", "arguments"] {
        for field in ["cwd", "workdir", "working_directory", "workingDirectory"] {
            for value in [
                json!(cwd),
                json!(home.path()),
                json!(""),
                json!(7),
                Value::Null,
            ] {
                let mut named = call(&session);
                named[container][field] = value.clone();
                assert_eq!(reported(&named, cwd), None, "{container}.{field}: {value}");
            }
        }
        // The container alone names no folder.
        let mut copied = call(&session);
        copied[container] = json!({"command": "cd .. && git log"});
        assert_eq!(reported(&copied, cwd), Some(session.clone()), "{container}");
    }
    // Two containers that disagree, one of them naming the session's folder.
    let mut both = call(&session);
    both["tool_input"]["cwd"] = json!(cwd);
    both["toolInput"] = json!({"cwd": home.path()});
    assert_eq!(reported(&both, cwd), None);
    let mut moved = call(&session);
    moved[COMMAND_DIRECTORY_FIELD] = json!(true);
    assert_eq!(reported(&moved, cwd), None);
}

#[test]
fn an_inner_evaluation_keeps_the_outer_session() {
    let home = Home::new("nested");
    let library = home.at(".local/lib");
    let library = library.to_str().unwrap();
    let in_home = scope(&call(&home.path()), home.path().to_str());
    {
        let session = home.at("work/app");
        let _inner = scope(&call(&session), session.to_str());
        assert!(!trusted_library_path(library, &home.path(), &home.path()));
    }
    assert!(!trusted_library_path(library, &home.path(), &home.path()));
    drop(in_home);
    // A bridged call that names a folder withholds the session while judged.
    {
        let session = home.at("work/app");
        let _outer = scope(&call(&session), session.to_str());
        assert!(trusted_library_path(library, &home.path(), &home.path()));
        {
            let mut named = call(&session);
            named["tool_input"]["cwd"] = json!(home.path());
            let _bridged = scope(&named, session.to_str());
            assert!(!trusted_library_path(library, &home.path(), &home.path()));
            let _inner = scope(&call(&session), session.to_str());
            assert!(!trusted_library_path(library, &home.path(), &home.path()));
        }
        assert!(trusted_library_path(library, &home.path(), &home.path()));
    }
    // An unknown folder is kept as well, not filled in by an inner one.
    let _unknown = scope(&json!({}), None);
    let session = home.at("work/app");
    let _inner = scope(&call(&session), session.to_str());
    assert!(!trusted_library_path(library, &home.path(), &home.path()));
}
