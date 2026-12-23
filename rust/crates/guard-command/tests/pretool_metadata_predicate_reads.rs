//! `test -f <path>` and `[ -f <path> ]` ask one bit about a path: a script
//! branches on whether the file it needs is there. The answer carries no
//! content, so the question survives both a name that reads like a
//! credential's and a target that does not exist yet, while the directories
//! a secret is actually kept in keep their review.

use crate::git_helper_fixture::shell_word;
use crate::pretool_home_layout_reads::{assert_decision, decide_with_shell_home, layout};

#[test]
fn a_metadata_predicate_answers_for_a_credential_named_file() {
    let layout = layout("predicate-credential-name");
    let (home, org) = (&layout.home, &layout.org);
    let service = org.join("service-api");
    std::fs::write(org.join("kubeconfig.digitalocean"), "clusters: []\n").unwrap();
    std::fs::write(service.join("deploy-kubeconfig.yaml"), "clusters: []\n").unwrap();
    let cwd = org.join("app-portal");
    for command in [
        format!(
            "test -f {}/kubeconfig.digitalocean && echo VISIBLE",
            shell_word(org)
        ),
        format!("[ -f {}/kubeconfig.digitalocean ]", shell_word(org)),
        format!("test -s {}/deploy-kubeconfig.yaml", shell_word(&service)),
        format!("test -r {}/kubeconfig.digitalocean", shell_word(org)),
    ] {
        assert_decision(&cwd, home, &command, true);
    }
}

#[test]
fn a_metadata_predicate_answers_for_a_path_that_is_not_there() {
    let layout = layout("predicate-missing");
    let (home, org) = (&layout.home, &layout.org);
    let service = org.join("service-api");
    let cwd = org.join("app-portal");
    for command in [
        format!(
            "test -f {}/dist/bundle.js && echo built",
            shell_word(&service)
        ),
        format!("test -d {}/dist", shell_word(&service)),
        "test -f ../service-api/dist/bundle.js".to_owned(),
        format!("[ -e {}/target/release/app ]", shell_word(&service)),
    ] {
        assert_decision(&cwd, home, &command, true);
    }
}

#[test]
fn a_predicate_on_a_credential_store_keeps_its_review() {
    let layout = layout("predicate-stores");
    let (home, org) = (&layout.home, &layout.org);
    let service = org.join("service-api");
    std::fs::create_dir_all(home.join(".ssh")).unwrap();
    std::fs::create_dir_all(home.join(".config/gh")).unwrap();
    std::fs::write(home.join(".ssh/id_rsa"), "synthetic\n").unwrap();
    std::fs::write(home.join(".ssh/known_hosts"), "synthetic\n").unwrap();
    std::fs::write(home.join(".config/gh/hosts.yml"), "synthetic\n").unwrap();
    std::fs::write(service.join(".env"), "TOKEN=synthetic\n").unwrap();
    let cwd = org.join("app-portal");
    for command in [
        "test -f ~/.ssh/id_rsa && echo VISIBLE".to_owned(),
        "test -f ~/.ssh/known_hosts".to_owned(),
        // Absent below a store: the answer would map the store's contents.
        "test -f ~/.ssh/id_ed25519".to_owned(),
        "test -f ~/.config/gh/hosts.yml".to_owned(),
        format!("test -s {}/.env", shell_word(&service)),
        // A missing hidden name is where a tool keeps its own login.
        format!("test -f {}/.aws-session", shell_word(&service)),
    ] {
        assert_decision(&cwd, home, &command, false);
    }
}

#[test]
fn a_metadata_predicate_answers_through_a_parent_component() {
    let layout = layout("predicate-parent-component");
    let (home, org) = (&layout.home, &layout.org);
    std::fs::write(org.join("kubeconfig.digitalocean"), "clusters: []\n").unwrap();
    std::fs::create_dir_all(home.join(".ssh")).unwrap();
    std::fs::write(home.join(".ssh/id_rsa"), "synthetic\n").unwrap();
    let cwd = org.join("app-portal");
    // A script names the file beside the directory it runs in. The kernel
    // resolves the parent component against that directory, and the answer is
    // the same one bit the absolute spelling gets.
    for command in [
        "test -f ../kubeconfig.digitalocean && echo VISIBLE",
        "[ -f ../kubeconfig.digitalocean ]",
        "test -f ./../kubeconfig.digitalocean",
        "ls -la ../kubeconfig.digitalocean",
    ] {
        assert_decision(&cwd, home, command, true);
    }
    // The resolved path still decides: a parent component that climbs into a
    // credential store keeps the store's review.
    for command in [
        "test -f ../../../.ssh/id_rsa",
        "ls -la ../../../.ssh/id_rsa",
    ] {
        assert_decision(&cwd, home, command, false);
    }
}

/// `test -d .git`, `[ -d .venv ]` and `test -d ~/.cargo` are how a script
/// learns whether it stands in a checkout, has a virtual environment or has
/// a toolchain installed. `ls -d` of each of these directories is already
/// allowed, and the predicate answers less than that listing prints.
#[test]
fn a_metadata_predicate_answers_for_a_hidden_directory_a_listing_may_name() {
    let layout = layout("predicate-hidden-directory");
    let (home, org) = (&layout.home, &layout.org);
    let cwd = org.join("app-portal");
    let service = org.join("service-api");
    std::fs::create_dir_all(cwd.join(".venv/bin")).unwrap();
    std::fs::create_dir_all(home.join(".cargo/bin")).unwrap();
    for command in [
        "test -d .git && echo repo".to_owned(),
        "[ -d .git ]".to_owned(),
        "[[ -d .git ]] && echo repo".to_owned(),
        "test -e .venv".to_owned(),
        "if [ -d .venv ]; then echo venv; fi".to_owned(),
        "test -L .venv".to_owned(),
        "test -d .github".to_owned(),
        format!("test -d {}/.git", shell_word(&service)),
        format!("test -d {}/.github", shell_word(&service)),
        "test -d ~/.cargo".to_owned(),
        "[ -d ~/.cargo ] && echo cargo".to_owned(),
    ] {
        assert_decision(&cwd, home, &command, true);
    }
}

/// The hidden directories a listing keeps its review for keep it here too.
#[test]
fn a_predicate_on_a_guarded_hidden_directory_keeps_its_review() {
    let layout = layout("predicate-guarded-hidden-directory");
    let (home, org) = (&layout.home, &layout.org);
    let cwd = org.join("app-portal");
    std::fs::create_dir_all(home.join(".ssh")).unwrap();
    std::fs::create_dir_all(home.join(".aws")).unwrap();
    std::fs::create_dir_all(cwd.join(".env.d")).unwrap();
    for command in [
        "test -d ~/.ssh && echo VISIBLE",
        "[ -d ~/.aws ]",
        "test -d .env.d",
        "test -d .env.d && cat .env.d/x",
    ] {
        assert_decision(&cwd, home, command, false);
    }
}

/// The shell expands `~` with its own `HOME`. When that is not the home
/// Guard resolved, a `~` spelling keeps its review; a relative hidden
/// directory still answers.
#[test]
fn a_tilde_predicate_keeps_its_review_when_the_shell_home_differs() {
    let layout = layout("predicate-hidden-shell-home");
    let (home, org) = (&layout.home, &layout.org);
    let cwd = org.join("app-portal");
    std::fs::create_dir_all(cwd.join(".venv/bin")).unwrap();
    std::fs::create_dir_all(home.join(".cargo/bin")).unwrap();
    for command in ["test -s ~/.cargo", "[ -d ~/.cargo ] && echo cargo"] {
        let result = decide_with_shell_home(&cwd, home, command, false);
        assert_ne!(
            result.decision, "allow",
            "{command}: {}",
            result.reason_code
        );
        let result = decide_with_shell_home(&cwd, home, command, true);
        assert_eq!(
            result.decision, "allow",
            "{command}: {}",
            result.reason_code
        );
    }
    let result = decide_with_shell_home(&cwd, home, "test -d .venv", false);
    assert_eq!(result.decision, "allow", "{}", result.reason_code);
}

/// `~other/.cargo` is another account's home, and `'.git '` is a different
/// entry from `.git`. Neither is the directory the hidden-directory proof
/// resolves, even when a same-named directory sits in the working directory.
#[cfg(unix)]
#[test]
fn a_predicate_operand_the_proof_does_not_resolve_keeps_its_review() {
    let layout = layout("predicate-hidden-other-spelling");
    let (home, org) = (&layout.home, &layout.org);
    let cwd = org.join("app-portal");
    std::fs::create_dir_all(cwd.join("~other/.cargo")).unwrap();
    std::fs::create_dir_all(home.join(".ssh")).unwrap();
    std::fs::write(home.join(".ssh/id_sample"), "sample\n").unwrap();
    std::os::unix::fs::symlink(home.join(".ssh/id_sample"), cwd.join(".git ")).unwrap();
    for command in [
        "test -s ~other/.cargo",
        "test -s '.git '",
        "[ -e \".git \" ]",
    ] {
        let result = decide_with_shell_home(&cwd, home, command, true);
        assert_ne!(
            result.decision, "allow",
            "{command}: {}",
            result.reason_code
        );
    }
    let result = decide_with_shell_home(&cwd, home, "test -d .git", true);
    assert_eq!(result.decision, "allow", "{}", result.reason_code);
    // Quotes are stripped before the proof, so `'~/.cargo'` would read as the
    // home's tool folder while the shell tests the entry in the project.
    std::fs::create_dir_all(home.join(".cargo")).unwrap();
    let tilde = org.join("app-tilde");
    std::fs::create_dir_all(tilde.join("~")).unwrap();
    std::os::unix::fs::symlink(home.join(".ssh/id_sample"), tilde.join("~/.cargo")).unwrap();
    for command in ["test -s '~/.cargo'", "[ -s \"~/.cargo\" ]"] {
        let result = decide_with_shell_home(&tilde, home, command, true);
        assert_ne!(
            result.decision, "allow",
            "{command}: {}",
            result.reason_code
        );
    }
    let result = decide_with_shell_home(&cwd, home, "test -d ~/.cargo", true);
    assert_eq!(result.decision, "allow", "{}", result.reason_code);
}
