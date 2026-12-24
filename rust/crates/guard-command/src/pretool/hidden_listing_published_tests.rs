//! Documents a sibling checkout publishes from a hidden folder, and the
//! hidden content beside them that keeps its review.

use super::hidden_listing::repository_hidden_source_document;
use super::hidden_listing_tests::{fixture_root, plant, read};
use std::path::Path;

const PUBLISHED: [&str; 9] = [
    ".github/actions/setup/action.yml",
    ".github/ISSUE_TEMPLATE/bug.yml",
    ".github/PULL_REQUEST_TEMPLATE/default.md",
    ".github/CODEOWNERS",
    ".github/dependabot.yml",
    ".github/tools/lint/package.json",
    ".github/workflows/ci.yml",
    ".changeset/quiet-rivers.md",
    ".well-known/agent-card.json",
];

fn git(repository: &Path, arguments: &[&str]) {
    let mut command = std::process::Command::new("git");
    // A repository the caller's environment names must not receive the commit.
    for name in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_NAMESPACE",
        "GIT_PREFIX",
    ] {
        command.env_remove(name);
    }
    let status = command
        .args(["-c", "user.name=fixture", "-c", "user.email=fixture"])
        .args(["-c", "commit.gpgsign=false", "-c", "core.hooksPath=none"])
        .args(arguments)
        .current_dir(repository)
        .env("HOME", repository)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "git {arguments:?}");
}

/// A checkout that commits every one of `names`.
fn checkout(root: &Path, names: &[&str]) {
    std::fs::create_dir_all(root).unwrap();
    git(root, &["init", "-q"]);
    for name in names {
        plant(&root.join(name), "name: fixture\n");
    }
    git(root, &["add", "-f", "--", "."]);
    git(root, &["commit", "-q", "-m", "fixture"]);
}

#[test]
fn a_sibling_checkout_opens_the_folders_it_publishes() {
    let root = fixture_root();
    let home = root.join("home");
    let session = home.join("code/app");
    let sibling = home.join("code/kit");
    let linked = home.join("trees/kit-fix");
    std::fs::create_dir_all(session.join(".git")).unwrap();
    checkout(&sibling, &PUBLISHED);
    std::fs::create_dir_all(linked.parent().unwrap()).unwrap();
    git(
        &sibling,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "fix",
            linked.to_str().unwrap(),
        ],
    );
    for checkout in [&sibling, &linked] {
        for name in PUBLISHED {
            let document = checkout.join(name);
            // From another checkout, from the plain folder that holds the
            // checkouts, and from the checkout itself.
            for cwd in [&session, &home.join("code"), checkout] {
                assert!(read(&document, &home, cwd), "{name} from {cwd:?}");
            }
        }
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn other_hidden_content_of_a_sibling_keeps_its_review() {
    let root = fixture_root();
    let home = root.join("home");
    let session = home.join("code/app");
    let sibling = home.join("code/kit");
    std::fs::create_dir_all(session.join(".git")).unwrap();
    let names = [
        ".private/notes.md",
        ".vscode/settings.json",
        ".codex-plugin/plugin.json",
        // The published folder is the one at the root of the checkout.
        "docs/.github/notes.md",
        ".private/.github/notes.md",
        ".private/CODEOWNERS",
        "docs/.github/CODEOWNERS",
        ".github/tools/CODEOWNERS",
        ".github/LICENSE",
        ".github/.private/notes.md",
        ".github/.npmrc",
        ".github/.env",
        ".github/.ssh/config.json",
        ".github/credentials.json",
        ".github/auth.json",
        ".github/deploy.pem",
    ];
    checkout(&sibling, &names);
    for name in names {
        assert!(!read(&sibling.join(name), &home, &session), "{name}");
    }
    let administrative = sibling.join(".git/.github/notes.md");
    plant(&administrative, "name: fixture\n");
    assert!(!read(&administrative, &home, &session));
    // The owners file is the one at the root from inside the checkout too.
    let nested = sibling.join("docs/.github/CODEOWNERS");
    assert!(!read(&nested, &home, &sibling));
    // A folder outside any checkout publishes nothing.
    let plain = home.join("code/plain/.github/actions/setup/action.yml");
    plant(&plain, "name: fixture\n");
    assert!(!read(&plain, &home, &session));
    // This rule does not answer for a dotfiles checkout at the home directory;
    // the home rules decide what is readable there.
    std::fs::create_dir_all(home.join(".git")).unwrap();
    let dotfiles = home.join(".github/actions/setup/action.yml");
    plant(&dotfiles, "name: fixture\n");
    assert!(!repository_hidden_source_document(
        &dotfiles.canonicalize().unwrap(),
        home.to_str(),
        session.to_str()
    ));
    #[cfg(unix)]
    {
        plant(&sibling.join(".private/kept.md"), "kept\n");
        let link = sibling.join(".github/kept.md");
        std::os::unix::fs::symlink(sibling.join(".private/kept.md"), &link).unwrap();
        assert!(!read(&link, &home, &session));
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_sibling_publishes_only_what_it_commits() {
    let root = fixture_root();
    let home = root.join("home");
    let session = home.join("code/app");
    let sibling = home.join("code/kit");
    std::fs::create_dir_all(session.join(".git")).unwrap();
    checkout(&sibling, &[".github/release.yml"]);
    let committed = sibling.join(".github/release.yml");
    assert!(read(&committed, &home, &session));
    // A draft nobody committed is not published, whatever folder holds it.
    let draft = sibling.join(".github/draft.md");
    plant(&draft, "name: fixture\n");
    assert!(!read(&draft, &home, &session));
    assert!(read(&draft, &home, &sibling));
    // A checkout a tool keeps below a hidden home directory.
    let cached = home.join(".cache/runner/kit");
    checkout(&cached, &[".github/release.yml"]);
    assert!(!read(&cached.join(".github/release.yml"), &home, &session));
    std::fs::remove_dir_all(root).unwrap();
}
