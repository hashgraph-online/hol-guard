use super::*;

#[test]
fn every_family_has_exactly_one_adapter() {
    // A new family must be added here and in the table.
    let families = |family: CredentialFamilyV1| match family {
        CredentialFamilyV1::GitHttps
        | CredentialFamilyV1::CodeHostApi
        | CredentialFamilyV1::PackageRegistry
        | CredentialFamilyV1::CloudCli
        | CredentialFamilyV1::ClusterApi
        | CredentialFamilyV1::RemoteDatabase
        | CredentialFamilyV1::ContainerEngine => (),
    };
    for adapter in CREDENTIAL_ADAPTERS_V1 {
        families(adapter.family);
        let count = CREDENTIAL_ADAPTERS_V1
            .iter()
            .filter(|other| other.family == adapter.family)
            .count();
        assert_eq!(count, 1, "{:?}", adapter.family);
        assert_eq!(
            credential_adapter_v1(adapter.family).map(|a| a.family),
            Some(adapter.family)
        );
    }
    assert!(credential_adapter_v1(CredentialFamilyV1::GitHttps).is_some());
    assert!(credential_adapter_v1(CredentialFamilyV1::CodeHostApi).is_some());
    assert!(credential_adapter_v1(CredentialFamilyV1::PackageRegistry).is_some());
    assert!(credential_adapter_v1(CredentialFamilyV1::CloudCli).is_some());
    assert!(credential_adapter_v1(CredentialFamilyV1::ClusterApi).is_some());
    assert!(credential_adapter_v1(CredentialFamilyV1::RemoteDatabase).is_some());
    assert!(credential_adapter_v1(CredentialFamilyV1::ContainerEngine).is_some());
}

#[test]
fn the_container_family_relays_screened_requests() {
    let adapter = credential_adapter_v1(CredentialFamilyV1::ContainerEngine).unwrap();
    assert_eq!(
        adapter.application,
        CredentialApplicationV1::ContainerEngineRelay
    );
    assert_eq!(adapter.box_view, BoxViewV1::PlaceholderContainerEngine);
    assert_eq!(adapter.lent_routes, LentRoutesV1::ContainerRequests);
    assert!(adapter.secret_class_paths.contains(&".docker/config.json"));
    assert_eq!(
        serde_json::to_string(&CredentialFamilyV1::ContainerEngine).unwrap(),
        "\"container-engine\""
    );
}

#[test]
fn the_database_family_signs_in_itself_and_lends_reads() {
    let adapter = credential_adapter_v1(CredentialFamilyV1::RemoteDatabase).unwrap();
    assert_eq!(adapter.application, CredentialApplicationV1::DatabaseSignIn);
    assert_eq!(adapter.box_view, BoxViewV1::PlaceholderDatabaseConnection);
    assert_eq!(adapter.lent_routes, LentRoutesV1::DatabaseReads);
    assert!(adapter.secret_class_paths.contains(&".pgpass"));
    assert_eq!(
        serde_json::to_string(&CredentialFamilyV1::RemoteDatabase).unwrap(),
        "\"remote-database\""
    );
}

#[test]
fn the_cluster_family_authenticates_reads_only() {
    let adapter = credential_adapter_v1(CredentialFamilyV1::ClusterApi).unwrap();
    assert_eq!(
        adapter.application,
        CredentialApplicationV1::ClusterAuthentication
    );
    assert_eq!(adapter.box_view, BoxViewV1::PlaceholderClusterConfiguration);
    assert_eq!(adapter.lent_routes, LentRoutesV1::ClusterReads);
    assert!(adapter.secret_class_paths.contains(&".kube/config"));
    assert_eq!(
        serde_json::to_string(&CredentialFamilyV1::ClusterApi).unwrap(),
        "\"cluster-api\""
    );
}

#[test]
fn the_cloud_family_signs_again_and_lends_reads() {
    let adapter = credential_adapter_v1(CredentialFamilyV1::CloudCli).unwrap();
    assert_eq!(adapter.application, CredentialApplicationV1::RequestSigning);
    assert_eq!(adapter.box_view, BoxViewV1::PlaceholderSigningKey);
    assert_eq!(adapter.lent_routes, LentRoutesV1::CloudReads);
    assert!(adapter.secret_class_paths.contains(&".aws/credentials"));
    assert_eq!(
        serde_json::to_string(&CredentialFamilyV1::CloudCli).unwrap(),
        "\"cloud-cli\""
    );
}

#[test]
fn secret_class_paths_stay_under_the_home_folder() {
    for adapter in CREDENTIAL_ADAPTERS_V1 {
        assert!(!adapter.secret_class_paths.is_empty());
        for path in adapter.secret_class_paths {
            assert!(!path.is_empty() && !path.starts_with('/') && !path.starts_with('~'));
            assert!(path
                .split('/')
                .all(|part| !part.is_empty() && part != "." && part != ".."));
        }
    }
}

#[test]
fn families_serialize_as_the_gate_spells_them() {
    assert_eq!(
        serde_json::to_string(&CredentialFamilyV1::GitHttps).unwrap(),
        "\"git-https\""
    );
    let parsed: CredentialFamilyV1 = serde_json::from_str("\"git-https\"").unwrap();
    assert_eq!(parsed, CredentialFamilyV1::GitHttps);
    assert!(serde_json::from_str::<CredentialFamilyV1>("\"git-ssh\"").is_err());
}

#[test]
fn git_ssh_remotes_fetch_over_https_through_the_broker() {
    let adapter = credential_adapter_v1(CredentialFamilyV1::GitHttps).unwrap();
    assert_eq!(adapter.ssh_remotes, SshRemotesV1::FetchOverHttps);
    assert_eq!(
        serde_json::to_string(&adapter.ssh_remotes).unwrap(),
        "\"fetch-over-https\""
    );
}

#[test]
fn the_code_host_api_family_lends_a_bearer_token_behind_a_placeholder() {
    let adapter = credential_adapter_v1(CredentialFamilyV1::CodeHostApi).unwrap();
    assert_eq!(
        serde_json::to_string(&CredentialFamilyV1::CodeHostApi).unwrap(),
        "\"code-host-api\""
    );
    assert_eq!(adapter.box_view, BoxViewV1::PlaceholderToken);
    assert_eq!(
        adapter.application,
        CredentialApplicationV1::BearerAuthorization
    );
    assert_eq!(adapter.lent_routes, LentRoutesV1::CodeHostPolicy);
    assert_eq!(adapter.ssh_remotes, SshRemotesV1::Unchanged);
}

#[test]
fn the_package_registry_family_lends_reads_behind_placeholder_configuration() {
    let adapter = credential_adapter_v1(CredentialFamilyV1::PackageRegistry).unwrap();
    assert_eq!(
        serde_json::to_string(&CredentialFamilyV1::PackageRegistry).unwrap(),
        "\"package-registry\""
    );
    assert_eq!(
        adapter.discovery,
        CredentialDiscoveryV1::RegistryConfiguration
    );
    assert_eq!(
        adapter.box_view,
        BoxViewV1::PlaceholderRegistryConfiguration
    );
    assert_eq!(adapter.lent_routes, LentRoutesV1::RegistryReads);
    assert!(adapter.secret_class_paths.contains(&".npmrc"));
}
