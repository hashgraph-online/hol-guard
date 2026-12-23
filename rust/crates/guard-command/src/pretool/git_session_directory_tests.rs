use super::test_home::Home;
use super::{climb_depth, reported, scope, trusted_library_path, COMMAND_DIRECTORY_FIELD};
use crate::pretool::PathContext;
use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;

const CLIMB: &str = "cd src && ls; cd .. && git log --oneline -3";

fn call(cwd: &Path) -> Value {
    json!({"cwd": cwd.to_str(), "tool_input": {"command": CLIMB}})
}

fn context(cwd: &Path) -> PathContext<'_> {
    PathContext {
        cwd: cwd.to_str(),
        cdpath_unset: true,
        ..Default::default()
    }
}

/// The answer for `entry`, judged from home during `payload` from `session`.
fn judged(home: &Home, entry: &Path, session: &Path, payload: &Value) -> bool {
    let _scope = scope(payload, &context(session));
    trusted_library_path(entry.to_str().unwrap(), &home.path(), &home.path())
}

fn trusts(home: &Home, entry: &Path, session: &Path) -> bool {
    judged(home, entry, session, &call(session))
}

#[test]
fn a_climb_out_of_a_project_keeps_a_home_library_folder() {
    let home = Home::new("quiet");
    let library = home.at(".local/lib");
    assert!(trusts(&home, &library, &home.at("app")));
    // From a subfolder, with one step back for each folder entered.
    let mut deeper = call(&home.at("app/src"));
    home.folder("app/src/deep/er");
    deeper["tool_input"]["command"] = json!("cd deep/er; ls -la; cd ../..; git status --short");
    assert!(judged(&home, &library, &home.at("app/src"), &deeper));
    // Without a recorded call the judged folder alone decides.
    let entry = library.to_str().unwrap();
    assert!(!trusted_library_path(entry, &home.path(), &home.path()));
    assert!(trusted_library_path(entry, &home.path(), &home.at("app")));
}

#[test]
fn only_a_plain_climb_is_read() {
    let home = Home::new("form");
    let app = home.at("app");
    symlink(home.at(".local"), app.join("linked")).unwrap();
    symlink(app.join("src"), app.join("inside")).unwrap();
    fs::write(app.join("file"), "").unwrap();
    home.folder("app/.hidden");
    for command in [
        CLIMB,
        "cd src; ls; cd ..; git status --short",
        "cd src && cd .. && git log",
        "cd  src &&  ls -la;ls -1 ; cd ..&&git log -12 --oneline",
        "cd src; cd ..; git status -s",
    ] {
        assert_eq!(climb_depth(command, &app), Some(1), "{command}");
    }
    assert_eq!(
        climb_depth("cd src/deep; ls; cd ../..; git log", &app),
        Some(2)
    );
    for command in [
        // Not the climb: the read could run somewhere else.
        "git log",
        "cd .. && git log",
        "cd ~ && git log",
        "cd && git log",
        "cd - && git log",
        "cd src && git log",
        "cd src && ls; cd ../.. && git log",
        "cd src/deep && ls; cd .. && git log",
        "cd src && ls; cd ../src && git log",
        "cd src && ls; cd ../ && git log",
        "cd src/ && ls; cd .. && git log",
        "cd ./src && ls; cd .. && git log",
        "cd src/../src && ls; cd ../../.. && git log",
        "cd /tmp && ls; cd .. && git log",
        "cd missing && ls; cd .. && git log",
        "cd file && ls; cd .. && git log",
        "cd linked && ls; cd .. && git log",
        "cd inside && ls; cd .. && git log",
        "cd .hidden && ls; cd .. && git log",
        "cd -P src && ls; cd .. && git log",
        "cd src && ls; cd .. && cd .. && git log",
        "pushd src && ls; cd .. && git log",
        // Another program, or one that can write.
        "cd src && ls && cp a b; cd .. && git log",
        "cd src && ln -s a b; cd .. && git log",
        "cd src && curl example.com; cd .. && git log",
        "cd src && ls ../lib; cd .. && git log",
        "cd src && ls --color; cd .. && git log",
        "cd src && ls > out; cd .. && git log",
        "cd src && ls; cd .. && git log | tee out",
        "cd src && ls | cat; cd .. && git log",
        "cd src && ls & cd .. && git log",
        "cd src && ls || true; cd .. && git log",
        "cd src && ls\ncd .. && git log",
        "cd src && $(ls); cd .. && git log",
        "cd src && ls; cd .. && git log; ls",
        "cd src && ls; cd .. && git log && git log",
        "cd src && ls; ; cd .. && git log",
        "cd src && ls; cd .. && git log;",
        "cd src && ls; cd .. && A=1 git log",
        "env cd src && ls; cd .. && git log",
        // Another Git command, or an option that names something.
        "cd src && ls; cd .. && git log --output=out",
        "cd src && ls; cd .. && git log -p",
        "cd src && ls; cd .. && git log -",
        "cd src && ls; cd .. && git log main",
        "cd src && ls; cd .. && git status --porcelain --ignored",
        "cd src && ls; cd .. && git -C app log",
        "cd src && ls; cd .. && git -c a=b log",
        "cd src && ls; cd .. && git fetch",
        "cd src && ls; cd .. && git diff",
        "cd src && ls; cd .. && git",
        "cd src && ls; cd .. && /usr/bin/git log",
        "",
    ] {
        assert_eq!(climb_depth(command, &app), None, "{command}");
    }
}

#[test]
fn a_call_that_holds_more_than_the_command_is_not_proven() {
    let home = Home::new("fields");
    let library = home.at(".local/lib");
    let app = home.at("app");
    let mut plain = call(&app);
    plain["tool_input"]["description"] = json!("History");
    plain["tool_input"]["timeout"] = json!(1000);
    plain["toolInput"] = json!({"command": CLIMB});
    assert!(judged(&home, &library, &app, &plain));
    for (field, value) in [
        ("env", json!({"CDPATH": "/"})),
        ("shell", json!("/bin/other")),
        ("description", json!({"env": "A=1"})),
        ("code", json!("write()")),
    ] {
        for container in ["tool_input", "toolInput"] {
            let mut more = plain.clone();
            more[container][field] = value.clone();
            assert!(!judged(&home, &library, &app, &more), "{container}.{field}");
        }
    }
    for copy in [
        json!({}),
        json!([]),
        json!("text"),
        json!({"command": "ls"}),
    ] {
        let mut copied = plain.clone();
        copied["arguments"] = copy.clone();
        assert!(!judged(&home, &library, &app, &copied), "{copy}");
    }
}

#[test]
fn a_shell_that_searches_for_folders_is_not_proven() {
    let home = Home::new("cdpath");
    let app = home.at("app");
    let searching = PathContext {
        cdpath_unset: false,
        ..context(&app)
    };
    let _scope = scope(&call(&app), &searching);
    let library = home.at(".local/lib");
    assert!(!trusted_library_path(
        library.to_str().unwrap(),
        &home.path(),
        &home.path()
    ));
}

#[test]
fn only_a_read_that_lands_in_home_is_judged_from_the_session() {
    let home = Home::new("lands");
    home.folder("work/other/src");
    home.repository("work/other");
    home.folder("work/lib");
    let library = home.at(".local/lib");
    // One step back from here is `work`, not home.
    assert!(!trusts(&home, &library, &home.at("work/other")));
    let app = home.at("app");
    let _scope = scope(&call(&app), &context(&app));
    let entry = |name: &str| home.at(name).to_str().unwrap().to_owned();
    let work = home.at("work");
    assert!(!trusted_library_path(
        &entry("work/lib"),
        &home.path(),
        &work
    ));
    assert!(!trusted_library_path(
        &entry(".local/lib"),
        &home.path(),
        &home.0
    ));
}

#[test]
fn a_session_in_home_keeps_the_answer_of_the_judged_folder() {
    let home = Home::new("in-home");
    let library = home.at(".local/lib");
    home.folder("src");
    assert!(!trusts(&home, &library, &home.path()));
    let link = home.0.join("home-link");
    symlink(home.path(), &link).unwrap();
    assert!(!trusts(&home, &library, &link));
}

#[test]
fn home_or_a_folder_above_it_as_a_checkout_keeps_the_stop() {
    let home = Home::new("home-checkout");
    let library = home.at(".local/lib");
    let app = home.at("app");
    for marker in ["home/.git", ".git", "home/HEAD"] {
        let marker = home.0.join(marker);
        assert!(trusts(&home, &library, &app));
        fs::write(&marker, "").unwrap();
        assert!(!trusts(&home, &library, &app), "{}", marker.display());
        fs::remove_file(&marker).unwrap();
    }
    home.repository("");
    assert!(!trusts(&home, &library, &app));
}

#[test]
fn a_session_outside_home_keeps_the_stop() {
    let home = Home::new("outside");
    let outside = home.0.join("outside");
    fs::create_dir_all(outside.join("src")).unwrap();
    home.repository("../outside");
    let library = home.at(".local/lib");
    assert!(!trusts(&home, &library, &outside));
    home.repository("");
    assert!(!trusts(&home, &library, &outside));
}

#[test]
fn a_session_reached_through_a_link_keeps_the_stop() {
    let home = Home::new("linked");
    let library = home.at(".local/lib");
    let app = home.at("app");
    // `cd ..` from here lands beside the link, not in home.
    fs::create_dir_all(home.0.join("other/.git")).unwrap();
    let link = home.0.join("other/app");
    symlink(&app, &link).unwrap();
    assert!(!trusts(&home, &library, &link));
    // Either spelling alone is enough.
    let scoped = |reported: &Path, runs_in: &Path| {
        let _scope = scope(&call(reported), &context(runs_in));
        trusted_library_path(library.to_str().unwrap(), &home.path(), &home.path())
    };
    assert!(!scoped(&link, &app));
    assert!(!scoped(&app, &link));
    // A link above home still climbs to home.
    let above = home.0.join("above");
    symlink(home.path(), &above).unwrap();
    assert!(trusts(&home, &library, &above.join("app")));
}

#[test]
fn a_library_folder_in_any_worktree_of_the_repository_keeps_the_stop() {
    let home = Home::new("worktrees");
    let linked = home.linked_worktree("app", "linked");
    home.folder("linked/src");
    home.folder("linked/lib");
    let outside = home.at(".local/lib");
    for session in [home.at("app"), linked] {
        assert!(trusts(&home, &outside, &session));
        for library in ["app/lib", "linked/lib", "app", "linked"] {
            let library = home.at(library);
            assert!(!trusts(&home, &library, &session), "{}", library.display());
        }
    }
    // Reached through a link, and listed beside a good folder.
    let link = home.at("app-link");
    symlink(home.at("app"), &link).unwrap();
    assert!(trusts(&home, &outside, &link));
    assert!(!trusts(&home, &home.at("app/lib"), &link));
    assert!(!trusts(&home, &link.join("lib"), &home.at("app")));
    let both = format!("{}:{}", outside.display(), home.at("linked/lib").display());
    assert!(!trusts(&home, Path::new(&both), &home.at("app")));
}

#[test]
fn a_repository_whose_worktrees_are_unknown_keeps_the_stop() {
    let home = Home::new("unknown-set");
    let library = home.at(".local/lib");
    let linked = home.linked_worktree("app", "linked");
    assert!(trusts(&home, &library, &home.at("app")));
    fs::rename(&linked, home.at("moved")).unwrap();
    assert!(!trusts(&home, &library, &home.at("app")));
    home.folder("plain/src");
    assert!(!trusts(&home, &library, &home.at("plain")));
}

#[test]
fn the_other_tests_of_an_entry_stay() {
    let home = Home::new("other-tests");
    let app = home.at("app");
    let library = home.at(".local/lib");
    assert!(!trusts(&home, &home.path(), &app));
    assert!(!trusts(&home, &home.at("missing"), &app));
    assert!(!trusts(&home, Path::new(".local/lib"), &app));
    let linked = home.at("linked-lib");
    symlink(&library, &linked).unwrap();
    assert!(!trusts(&home, &linked, &app));
    fs::set_permissions(&library, fs::Permissions::from_mode(0o775)).unwrap();
    assert!(!trusts(&home, &library, &app));
}

#[test]
fn only_the_folder_the_hook_reported_counts() {
    let home = Home::new("reported");
    let session = home.at("app");
    let cwd = session.to_str();
    assert_eq!(reported(&call(&session), cwd), Some(session.clone()));
    assert_eq!(reported(&call(&session), None), None);
    assert_eq!(reported(&call(Path::new("app")), cwd), None);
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
        copied[container] = json!({"command": CLIMB});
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
fn a_part_of_a_call_never_proves_more_than_the_whole() {
    let home = Home::new("nested");
    let library = home.at(".local/lib");
    let app = home.at("app");
    let trusted = || trusted_library_path(library.to_str().unwrap(), &home.path(), &home.path());
    // A call that also writes, with the climb as one of its parts.
    let mut writes = call(&app);
    writes["tool_input"]["command"] = json!(format!("cp a b; {CLIMB}"));
    for unproven in [writes, json!({})] {
        let _outer = scope(&unproven, &context(&app));
        let _part = scope(&call(&app), &context(&app));
        assert!(!trusted());
    }
    let _outer = scope(&call(&app), &context(&app));
    assert!(trusted());
    {
        // A part that names a folder withholds the record while judged.
        let mut named = call(&app);
        named["tool_input"]["cwd"] = json!(home.path());
        let _named = scope(&named, &context(&app));
        assert!(!trusted());
        let _part = scope(&call(&app), &context(&app));
        assert!(!trusted());
    }
    assert!(trusted());
}
