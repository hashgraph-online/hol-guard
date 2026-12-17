//! The box's view of the lent cloud key pair (GSB-T220).
//!
//! While the broker lends a cloud key pair, the box's cloud CLI gets a
//! placeholder pair in the variables it reads first, so it signs every
//! request with a key that grants nothing. The broker discards that
//! signature and signs again. Every other way the CLI could find a
//! credential of its own is cleared, so the placeholder is what it uses.

use std::path::Path;

use serde_json::Value;

use super::CODE_HOST_PLACEHOLDER;

/// Not a key id the provider issued.
pub(super) const KEY_ID_PLACEHOLDER: &str = "GUARDPLACEHOLDERKEYID";
const KEY_ID: &str = "AWS_ACCESS_KEY_ID";
const SECRET: &str = "AWS_SECRET_ACCESS_KEY";
const REGIONS: &[&str] = &["AWS_REGION", "AWS_DEFAULT_REGION"];
/// Variables that would point the CLI at another credential: a profile, a
/// session token, a role, a container or instance endpoint.
const CLEARED: &[&str] = &[
    "AWS_SESSION_TOKEN",
    "AWS_SECURITY_TOKEN",
    "AWS_PROFILE",
    "AWS_DEFAULT_PROFILE",
    "AWS_ROLE_ARN",
    "AWS_WEB_IDENTITY_TOKEN_FILE",
    "AWS_CONTAINER_CREDENTIALS_FULL_URI",
    "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
    "AWS_CONTAINER_AUTHORIZATION_TOKEN",
    "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
];
const MAX_REGION: usize = 32;

/// The cloud part of a session reply.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Cloud {
    /// The region the person's own configuration names, when the reply
    /// carries a plain one.
    region: Option<String>,
}

/// The cloud view when the reply says the broker lends a key pair.
pub(super) fn from_payload(payload: &Value) -> Option<Cloud> {
    if payload.get("cloud_signing") != Some(&Value::Bool(true)) {
        return None;
    }
    let region = payload
        .get("cloud_region")
        .and_then(Value::as_str)
        .filter(|region| {
            !region.is_empty()
                && region.len() <= MAX_REGION
                && region
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
        .map(str::to_owned);
    Some(Cloud { region })
}

impl Cloud {
    pub(super) fn apply(&self, environment: &mut std::collections::BTreeMap<String, String>) {
        for name in CLEARED {
            environment.remove(*name);
        }
        environment.insert(KEY_ID.to_owned(), KEY_ID_PLACEHOLDER.to_owned());
        environment.insert(SECRET.to_owned(), CODE_HOST_PLACEHOLDER.to_owned());
        // A region the run already chose, under either name, stays the only
        // one: the host region fills in only when the run named none.
        let chosen = REGIONS.iter().any(|name| environment.contains_key(*name));
        if let (Some(region), false) = (&self.region, chosen) {
            for name in REGIONS {
                environment.insert((*name).to_owned(), region.clone());
            }
        }
    }
}

/// The tool credentials a session reply lends: a cloud key pair (GSB-T220)
/// a cluster API credential (GSB-T221), a database password (GSB-T222) and
/// a container engine (GSB-T223).
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Tools {
    cloud: Option<Cloud>,
    cluster: Option<cluster::Cluster>,
    database: Option<database::Database>,
    container: Option<container::Container>,
}

impl Tools {
    pub(super) fn from_payload(payload: &Value) -> Self {
        Tools {
            cloud: from_payload(payload),
            cluster: cluster::from_payload(payload),
            database: database::from_payload(payload),
            container: container::from_payload(payload),
        }
    }

    /// Point the box's tools at their placeholders; `authority` is the box
    /// authority's file, which a cluster client verifies the broker with.
    pub(super) fn apply(
        &self,
        private_tmp: &Path,
        authority: &Path,
        environment: &mut std::collections::BTreeMap<String, String>,
    ) -> std::io::Result<()> {
        if let Some(cloud) = &self.cloud {
            cloud.apply(environment);
        }
        if let Some(database) = &self.database {
            database.apply(environment);
        }
        if let Some(container) = &self.container {
            container.apply(private_tmp, environment)?;
        }
        match &self.cluster {
            Some(cluster) => cluster.apply(private_tmp, authority, environment),
            None => Ok(()),
        }
    }

    /// Remove again the settings a lent tool's view cleared. Workspace
    /// variables are added after `apply` and only fill absent names, so a
    /// `.env` line could otherwise bring back one that sends the client
    /// past the broker.
    pub(super) fn clear(&self, environment: &mut std::collections::BTreeMap<String, String>) {
        let database = self.database.is_some().then_some(database::CLEARED);
        let container = self.container.is_some().then_some(container::CLEARED);
        for name in database.into_iter().chain(container).flatten() {
            environment.remove(*name);
        }
    }
}

#[path = "contained_workspace_sink_egress_cluster.rs"]
mod cluster;
#[path = "contained_workspace_sink_egress_container.rs"]
mod container;
#[path = "contained_workspace_sink_egress_database.rs"]
mod database;

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde_json::json;

    use super::*;

    #[test]
    fn the_box_signs_with_the_placeholder_pair_only() {
        let cloud =
            from_payload(&json!({"cloud_signing": true, "cloud_region": "eu-west-2"})).unwrap();
        let mut environment = BTreeMap::from([
            ("AWS_PROFILE".to_owned(), "example".to_owned()),
            ("AWS_SESSION_TOKEN".to_owned(), "box-token".to_owned()),
            (KEY_ID.to_owned(), "BOXKEY".to_owned()),
            ("AWS_DEFAULT_REGION".to_owned(), "us-east-1".to_owned()),
        ]);
        cloud.apply(&mut environment);
        assert_eq!(environment[KEY_ID], KEY_ID_PLACEHOLDER);
        assert_eq!(environment[SECRET], CODE_HOST_PLACEHOLDER);
        assert!(!environment.contains_key("AWS_PROFILE"));
        assert!(!environment.contains_key("AWS_SESSION_TOKEN"));
        assert!(!environment.contains_key("AWS_REGION"));
        assert_eq!(environment["AWS_DEFAULT_REGION"], "us-east-1");
        let mut unset = BTreeMap::new();
        cloud.apply(&mut unset);
        assert_eq!(unset["AWS_REGION"], "eu-west-2");
        assert_eq!(unset["AWS_DEFAULT_REGION"], "eu-west-2");
    }

    #[test]
    fn a_workspace_variable_cannot_bring_back_a_cleared_tool_setting() {
        let tools = Tools::from_payload(&json!({
            "port": 4100,
            "proxy_url": "http://session-1:example-token@127.0.0.1:4100",
            "database_server": {"user": "reader", "name": "items"},
            "container_engine": true,
        }));
        let mut environment = BTreeMap::from([
            ("PGHOSTADDR".to_owned(), "192.0.2.10".to_owned()),
            ("DOCKER_CONTEXT".to_owned(), "elsewhere".to_owned()),
            ("EDITOR".to_owned(), "vi".to_owned()),
        ]);
        tools.clear(&mut environment);
        assert!(!environment.contains_key("PGHOSTADDR"));
        assert!(!environment.contains_key("DOCKER_CONTEXT"));
        assert_eq!(environment["EDITOR"], "vi");
        // With nothing lent, nothing is cleared.
        let mut kept = BTreeMap::from([("PGHOSTADDR".to_owned(), "192.0.2.10".to_owned())]);
        Tools::default().clear(&mut kept);
        assert!(kept.contains_key("PGHOSTADDR"));
    }

    #[test]
    fn no_signing_no_view_and_an_odd_region_is_dropped() {
        assert!(from_payload(&json!({"cloud_signing": false})).is_none());
        assert!(from_payload(&json!({})).is_none());
        let cloud =
            from_payload(&json!({"cloud_signing": true, "cloud_region": "eu west"})).unwrap();
        assert_eq!(cloud, Cloud::default());
    }
}
