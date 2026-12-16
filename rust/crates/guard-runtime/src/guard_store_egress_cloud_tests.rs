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
    assert!(lend(home(Some(pair), Some("[default]\nregion = eu-west-2\n")).path()).is_some());
}

#[test]
fn only_a_plain_region_reaches_the_box() {
    let odd = home(None, Some("[default]\nregion = eu-west-2; echo\n"));
    assert!(region(odd.path()).is_none());
    let none = home(None, Some("[profile other]\nregion = eu-west-2\n"));
    assert!(region(none.path()).is_none());
}
