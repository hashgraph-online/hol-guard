use std::fs;

use guard_contracts::CredentialFamilyV1;

use super::*;

fn home(credentials: Option<&str>, config: Option<&str>) -> tempfile::TempDir {
    let home = tempfile::tempdir().unwrap();
    fs::create_dir(home.path().join(".aws")).unwrap();
    if let Some(text) = credentials {
        fs::write(home.path().join(CREDENTIALS_FILE), text).unwrap();
    }
    if let Some(text) = config {
        fs::write(home.path().join(CONFIG_FILE), text).unwrap();
    }
    home
}

#[test]
fn the_default_static_key_pair_is_lent() {
    let home = home(
        Some(
            "[other]\naws_access_key_id = OTHERKEY\naws_secret_access_key = other-secret\n\n\
             [default]\naws_access_key_id = SYNTHETICKEYID000001\n\
             aws_secret_access_key = synthetic-signing-secret-value\n",
        ),
        Some("[default]\nregion = eu-west-2\n"),
    );
    let lent = lend(home.path()).unwrap();
    assert_eq!(lent.family(), CredentialFamilyV1::CloudCli);
    assert_eq!(region(home.path()).as_deref(), Some("eu-west-2"));
}

#[test]
fn an_indirect_or_ambiguous_profile_lends_nothing() {
    for text in [
        "[default]\ncredential_process = /opt/example/issue\n",
        "[default]\naws_access_key_id = K\naws_secret_access_key = s\nrole_arn = arn:example\n",
        "[default]\naws_access_key_id = K\naws_access_key_id = J\naws_secret_access_key = s\n",
        "[default]\naws_access_key_id = K\n",
        "[other]\naws_access_key_id = K\naws_secret_access_key = s\n",
    ] {
        assert!(lend(home(Some(text), None).path()).is_none(), "{text}");
    }
    assert!(lend(home(None, None).path()).is_none());
    let pair = "[default]\naws_access_key_id = K\naws_secret_access_key = s\n";
    let doubled = format!("{pair}aws_session_token = t\naws_session_token = u\n");
    assert!(lend(home(Some(&doubled), None).path()).is_none());
    let role = "[default]\nrole_arn = arn:example\nsource_profile = other\n";
    assert!(lend(home(Some(pair), Some(role)).path()).is_none());
    // The CLI reads `:` as it reads `=`, and a line it is neither lends nothing.
    let colon = "[default]\nrole_arn: arn:example\nsource_profile: other\n";
    assert!(lend(home(Some(pair), Some(colon)).path()).is_none());
    let bare = "[default]\nregion = eu-west-2\nrole_arn\n";
    assert!(lend(home(Some(pair), Some(bare)).path()).is_none());
    assert!(lend(home(Some(pair), Some("[default]\nregion = eu-west-2\n")).path()).is_some());
}

#[test]
fn only_a_plain_region_reaches_the_box() {
    let odd = home(None, Some("[default]\nregion = eu-west-2; echo\n"));
    assert!(region(odd.path()).is_none());
    let none = home(None, Some("[profile other]\nregion = eu-west-2\n"));
    assert!(region(none.path()).is_none());
}

const PAIR: &str = "[default]\naws_access_key_id = GUARDTESTKEYID0001\naws_secret_access_key = synthetic-secret-value\n";

#[test]
fn a_role_under_the_named_default_profile_header_lends_nothing() {
    for header in ["[profile default]", "[profile  \"default\"]", "[ default ]"] {
        let config = format!("{header}\nrole_arn = arn:synthetic:role/example\n");
        let home = home(Some(PAIR), Some(&config));
        assert!(lend(home.path()).is_none(), "{header}");
    }
    let home = home(Some(PAIR), Some("[profile default]\nregion = eu-west-2\n"));
    assert!(lend(home.path()).is_some());
    assert_eq!(region(home.path()).as_deref(), Some("eu-west-2"));
}

#[test]
fn a_default_profile_headed_twice_lends_nothing() {
    let doubled = format!("{PAIR}[default]\naws_access_key_id = GUARDTESTKEYID0002\n");
    assert!(lend(home(Some(&doubled), None).path()).is_none());
    let config =
        "[default]\nregion = eu-west-2\n[profile default]\nrole_arn = arn:synthetic:role/example\n";
    let home = home(Some(PAIR), Some(config));
    assert!(lend(home.path()).is_none());
    assert_eq!(region(home.path()), None);
}

#[cfg(unix)]
#[test]
fn a_configuration_file_the_broker_will_not_read_lends_nothing() {
    let home = home(Some(PAIR), None);
    let elsewhere = home.path().join("elsewhere-config");
    fs::write(&elsewhere, "[default]\nregion = eu-west-2\n").unwrap();
    std::os::unix::fs::symlink(&elsewhere, home.path().join(".aws/config")).unwrap();
    assert!(lend(home.path()).is_none());
}

#[test]
fn the_input_stamp_changes_when_the_key_pair_file_does() {
    let home = home(None, Some("[default]\nregion = eu-west-2\n"));
    let absent = inputs(home.path());
    assert_eq!(absent.len(), 2);
    assert!(absent[0].is_none() && absent[1].is_some());
    let file = home.path().join(CREDENTIALS_FILE);
    fs::write(&file, "[default]\naws_access_key_id = AKIDEXAMPLE\n").unwrap();
    let added = inputs(home.path());
    assert_ne!(added, absent);
    fs::write(&file, "[default]\naws_access_key_id = AKIDEXAMPLE2\n").unwrap();
    assert_ne!(inputs(home.path()), added);
}
