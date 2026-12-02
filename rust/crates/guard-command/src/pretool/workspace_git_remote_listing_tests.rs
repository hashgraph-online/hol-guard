use super::listing;

fn lists(command: &str) -> bool {
    let arguments: Vec<String> = command.split_whitespace().map(str::to_owned).collect();
    listing(&arguments)
}

#[test]
fn listings_read_only_the_configuration() {
    assert!(lists("remote"));
    assert!(lists("remote -v"));
    assert!(lists("remote --verbose"));
    assert!(lists("remote get-url origin"));
    assert!(lists("remote get-url --push origin"));
    assert!(lists("remote get-url --all origin"));
}

#[test]
fn remote_operations_that_reach_the_network_keep_their_review() {
    assert!(!lists("remote update"));
    assert!(!lists("remote -v update"));
    assert!(!lists("remote prune origin"));
    assert!(!lists("remote show origin"));
    assert!(!lists("remote show -n origin"));
    assert!(!lists("remote set-head origin -a"));
}

#[test]
fn remote_configuration_writes_keep_their_review() {
    assert!(!lists("remote add upstream https://example.test/repo.git"));
    assert!(!lists(
        "remote set-url origin https://example.test/repo.git"
    ));
    assert!(!lists("remote rename origin upstream"));
    assert!(!lists("remote remove origin"));
}

#[test]
fn other_spellings_keep_their_review() {
    assert!(!lists(""));
    assert!(!lists("-C ../other remote -v"));
    assert!(!lists("-c core.pager=less remote -v"));
    assert!(!lists("remote get-url"));
    assert!(!lists("remote get-url origin upstream"));
    assert!(!lists("remote get-url --bogus origin"));
    assert!(!lists("log --oneline"));
}
