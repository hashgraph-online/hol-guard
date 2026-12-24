//! Documents a sibling checkout publishes from a hidden folder, and the
//! hidden content beside them that keeps its review.

use super::hidden_listing::repository_hidden_source_document;
use super::hidden_listing_tests::{fixture_root, plant, read};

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

#[test]
fn a_sibling_checkout_opens_the_folders_it_publishes() {
    let root = fixture_root();
    let home = root.join("home");
    let session = home.join("code/app");
    let sibling = home.join("code/kit");
    let linked = home.join("trees/kit-fix");
    std::fs::create_dir_all(session.join(".git")).unwrap();
    std::fs::create_dir_all(sibling.join(".git")).unwrap();
    std::fs::create_dir_all(&linked).unwrap();
    std::fs::write(linked.join(".git"), "gitdir: /src/kit/.git/worktrees/fix\n").unwrap();
    for checkout in [&sibling, &linked] {
        for name in PUBLISHED {
            let document = checkout.join(name);
            plant(&document, "name: fixture\n");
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
    std::fs::create_dir_all(sibling.join(".git")).unwrap();
    for name in [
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
        ".git/.github/notes.md",
    ] {
        plant(&sibling.join(name), "name: fixture\n");
        assert!(!read(&sibling.join(name), &home, &session), "{name}");
    }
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
