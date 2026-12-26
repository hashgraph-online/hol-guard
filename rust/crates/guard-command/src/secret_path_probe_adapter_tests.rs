//! GSB-T086: every file a credential adapter names stays secret-class, so a
//! host read of it keeps its review whatever the broker lends.

use std::path::Path;

use guard_contracts::CREDENTIAL_ADAPTERS_V1;

use super::is_request_secret_path;

#[test]
fn every_credential_adapter_path_is_secret_class() {
    let home = Path::new("/home/example-user");
    let elsewhere = Path::new("/work/example-repo");
    for adapter in CREDENTIAL_ADAPTERS_V1 {
        for relative in adapter.secret_class_paths {
            let absolute = home.join(relative);
            let absolute = absolute.to_str().unwrap();
            assert!(
                is_request_secret_path(absolute, Some(elsewhere), Some(home)),
                "{absolute} is not secret-class"
            );
            let tilde = format!("~/{relative}");
            assert!(
                is_request_secret_path(&tilde, Some(elsewhere), Some(home)),
                "{tilde} is not secret-class"
            );
        }
    }
}

#[test]
fn a_file_under_the_engine_contexts_is_secret_class() {
    let home = Path::new("/home/example-user");
    let elsewhere = Path::new("/work/example-repo");
    for path in [
        "~/.docker/contexts/meta/0a1b/meta.json",
        "~/.docker/contexts/tls/0a1b/docker/key.pem",
    ] {
        assert!(
            is_request_secret_path(path, Some(elsewhere), Some(home)),
            "{path} is not secret-class"
        );
    }
}
