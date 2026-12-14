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
