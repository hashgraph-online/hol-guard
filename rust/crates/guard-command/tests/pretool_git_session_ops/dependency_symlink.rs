//! Dependency links written into a linked worktree, compared with the same
//! link written into the primary checkout.

use super::session;

#[test]
fn dependency_symlink_is_quiet_only_between_checkouts_of_one_repository() {
    let session = session("symlink");
    let primary = session.primary.display();
    let worktree = session.worktree.display();
    let link = format!("ln -s {primary}/node_modules {worktree}/node_modules");
    session.assert_allow(&link, "native_exact_safe_command");
    let unrelated = session.home.join("unrelated");
    std::fs::create_dir_all(unrelated.join("node_modules")).unwrap();
    std::fs::create_dir_all(session.primary.join(".cache")).unwrap();
    for command in [
        format!("ln -sf {primary}/node_modules {worktree}/node_modules"),
        format!("ln -sn {primary}/node_modules {worktree}/node_modules"),
        format!("ln -s -f {primary}/node_modules {worktree}/node_modules"),
        format!("ln {primary}/node_modules {worktree}/node_modules"),
        format!("ln -s {primary}/missing {worktree}/node_modules"),
        format!("ln -s {primary}/node_modules {worktree}/tracked.txt"),
        format!(
            "ln -s {primary}/node_modules {}/node_modules",
            unrelated.display()
        ),
        format!("ln -s {}/.ssh {worktree}/keys", session.home.display()),
    ] {
        session.assert_not_allow(&command);
    }
    // The session folder holds the primary checkout, so its linked worktree is
    // written like the folder itself: any other link is allowed exactly when
    // it would be inside the primary checkout. A stopped link may still differ
    // in how it stops, since containment covers the folder and not a worktree
    // outside it.
    let mut mismatches = Vec::new();
    for (source, destination) in [
        (format!("{primary}/node_modules"), ".envrc"),
        (format!("{primary}/node_modules"), "src/node_modules"),
        (format!("{primary}/tracked.txt"), "tracked-link"),
        (format!("{primary}/.git"), "git-dir"),
        (format!("{primary}/.cache"), "cache"),
        (primary.to_string(), "primary"),
        (
            format!("{}/node_modules", unrelated.display()),
            "dependency-link",
        ),
    ] {
        for suffix in ["", " && id"] {
            let decide = |checkout: &dyn std::fmt::Display| {
                let command = format!("ln -s {source} {checkout}/{destination}{suffix}");
                let result = session.evaluate(&command);
                (result.minimum_action, result.reason_code)
            };
            let (in_worktree, in_primary) = (decide(&worktree), decide(&primary));
            if (in_worktree.0 == "allow") != (in_primary.0 == "allow") {
                mismatches.push(format!(
                    "{source} -> {destination}{suffix}: {in_worktree:?} vs {in_primary:?}"
                ));
            }
        }
    }
    assert!(mismatches.is_empty(), "{mismatches:#?}");
}
