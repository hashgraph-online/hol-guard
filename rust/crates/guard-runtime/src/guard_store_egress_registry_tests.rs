use super::*;

const NPMRC: &str = "\
registry=https://registry.packages.example.test/npm/private/
//registry.packages.example.test/npm/private/:_authToken=synthetic-registry-token
//registry.packages.example.test/:_authToken=synthetic-root-token
//other.example.test/:_authToken=${SYNTHETIC_TOKEN_VARIABLE}
# //commented.example.test/:_authToken=synthetic-commented-token
//ported.example.test:8443/:_authToken=synthetic-port-token
//mixed.example.test/:_authToken=\"synthetic-quoted-token\"
";

fn home_with(text: &str) -> tempfile::TempDir {
    let home = tempfile::tempdir().unwrap();
    std::fs::write(home.path().join(".npmrc"), text).unwrap();
    home
}

fn lent_for(registries: &[&str], text: &str) -> BTreeMap<Host, Lent> {
    let home = home_with(text);
    let registries: Vec<String> = registries.iter().map(|r| (*r).to_owned()).collect();
    let mut lent = BTreeMap::new();
    lend(&registries, home.path(), &mut lent);
    lent
}

#[test]
fn a_pinned_registry_borrows_its_most_specific_home_token() {
    let lent = lent_for(
        &["https://registry.packages.example.test/npm/private"],
        NPMRC,
    );
    let host = Host::parse("registry.packages.example.test").unwrap();
    let credential = lent.get(&host).unwrap();
    assert_eq!(credential.family(), CredentialFamilyV1::PackageRegistry);
    assert_eq!(credential.prefix(), "/npm/private/");
}

#[test]
fn quoted_values_are_read_and_variables_ports_and_comments_are_not() {
    let lent = lent_for(
        &[
            "https://mixed.example.test/",
            "https://other.example.test/",
            "https://ported.example.test:8443/",
            "https://commented.example.test/",
        ],
        NPMRC,
    );
    let hosts: Vec<String> = lent.keys().map(ToString::to_string).collect();
    assert_eq!(hosts, ["mixed.example.test"]);
}

#[test]
fn a_registry_that_is_not_pinned_or_not_https_lends_nothing() {
    assert!(lent_for(&[], NPMRC).is_empty());
    assert!(lent_for(&["http://registry.packages.example.test/"], NPMRC).is_empty());
    assert!(lent_for(
        &["https://someone:pass@registry.packages.example.test/"],
        NPMRC
    )
    .is_empty());
}

#[test]
fn a_host_whose_registries_pick_different_tokens_lends_none() {
    let lent = lent_for(
        &[
            "https://registry.packages.example.test/npm/private/",
            "https://registry.packages.example.test/npm/public/",
        ],
        NPMRC,
    );
    assert!(lent.is_empty());
}

#[test]
fn another_familys_credential_for_the_host_is_kept() {
    let home = home_with(NPMRC);
    let host = Host::parse("mixed.example.test").unwrap();
    let mut lent = BTreeMap::new();
    lent.insert(
        host.clone(),
        Lent::new(
            CredentialFamilyV1::GitHttps,
            "example-user".into(),
            "synthetic-git-secret".into(),
        )
        .unwrap(),
    );
    lend(
        &["https://mixed.example.test/".to_owned()],
        home.path(),
        &mut lent,
    );
    assert_eq!(lent[&host].family(), CredentialFamilyV1::GitHttps);
}

#[test]
fn no_home_configuration_lends_nothing() {
    let home = tempfile::tempdir().unwrap();
    let mut lent = BTreeMap::new();
    lend(
        &["https://registry.packages.example.test/".to_owned()],
        home.path(),
        &mut lent,
    );
    assert!(lent.is_empty());
}
