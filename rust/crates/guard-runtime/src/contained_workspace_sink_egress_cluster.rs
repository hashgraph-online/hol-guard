//! The box's view of the lent cluster credential (GSB-T221).
//!
//! While the broker lends to a cluster's API server, the box's cluster
//! client gets a configuration of its own in the box's private directory,
//! named by the variable the client reads before the home folder's file. It
//! names the same server, trusts the box authority, which the broker
//! terminates the client's TLS with, and carries a placeholder token. The
//! broker removes that token and authenticates each read itself.

use std::path::Path;

use serde_json::{json, Value};

use super::super::write_box_file;
use super::CODE_HOST_PLACEHOLDER;

const CONFIG_FILE: &str = "guard-cluster-config.json";
const CONFIG_VARIABLE: &str = "KUBECONFIG";
const NAME: &str = "guard-lent-cluster";
const MAX_SERVER: usize = 270;

/// The cluster part of a session reply.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Cluster {
    /// `https://host:port`, as the broker lends to it.
    server: String,
    /// The namespace the person's context selects, when it is a plain name.
    namespace: Option<String>,
}

/// The cluster view when the reply names a lent cluster server.
pub(super) fn from_payload(payload: &Value) -> Option<Cluster> {
    let server = payload.get("cluster_server")?.as_str()?;
    let authority = server.strip_prefix("https://")?;
    let (host, port) = authority.rsplit_once(':')?;
    let plain_host = !host.is_empty()
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'-');
    let plain_port = port.parse::<u16>().is_ok_and(|port| port != 0);
    let namespace = payload
        .get("cluster_namespace")
        .and_then(Value::as_str)
        .filter(|name| crate::guard_store_egress_cluster::plain_namespace(name))
        .map(str::to_owned);
    (server.len() <= MAX_SERVER && plain_host && plain_port).then(|| Cluster {
        server: server.to_owned(),
        namespace,
    })
}

impl Cluster {
    pub(super) fn apply(
        &self,
        private_tmp: &Path,
        authority: &Path,
        environment: &mut std::collections::BTreeMap<String, String>,
    ) -> std::io::Result<()> {
        let invalid = || std::io::Error::from(std::io::ErrorKind::InvalidInput);
        let authority = authority.to_str().ok_or_else(invalid)?;
        let config = private_tmp.join(CONFIG_FILE);
        let config = config.to_str().ok_or_else(invalid)?;
        let mut context = json!({"cluster": NAME, "user": NAME});
        if let Some(namespace) = &self.namespace {
            context["namespace"] = json!(namespace);
        }
        // JSON is YAML, so the client reads this as its own format.
        let document = json!({
            "apiVersion": "v1",
            "kind": "Config",
            "current-context": NAME,
            "clusters": [{
                "name": NAME,
                "cluster": {"server": self.server, "certificate-authority": authority},
            }],
            "users": [{"name": NAME, "user": {"token": CODE_HOST_PLACEHOLDER}}],
            "contexts": [{"name": NAME, "context": context}],
        });
        let bytes = serde_json::to_vec(&document).map_err(|_| invalid())?;
        write_box_file(private_tmp, CONFIG_FILE, &bytes)?;
        environment.insert(CONFIG_VARIABLE.to_owned(), config.to_owned());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reply_with_a_plain_server_gets_a_placeholder_configuration() {
        let cluster =
            from_payload(&json!({"cluster_server": "https://api.cluster.example.test:6443"}))
                .unwrap();
        let directory = tempfile::tempdir().unwrap();
        let authority = directory.path().join("authority.pem");
        let mut environment = std::collections::BTreeMap::new();
        environment.insert(CONFIG_VARIABLE.to_owned(), "/elsewhere/config".to_owned());
        cluster
            .apply(directory.path(), &authority, &mut environment)
            .unwrap();
        let path = directory.path().join(CONFIG_FILE);
        assert_eq!(environment[CONFIG_VARIABLE], path.to_str().unwrap());
        let written: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let entry = &written["clusters"][0]["cluster"];
        assert_eq!(entry["server"], "https://api.cluster.example.test:6443");
        assert_eq!(entry["certificate-authority"], authority.to_str().unwrap());
        assert_eq!(written["users"][0]["user"]["token"], CODE_HOST_PLACEHOLDER);
        assert_eq!(written["current-context"], NAME);
        assert!(written["contexts"][0]["context"].get("namespace").is_none());
    }

    #[test]
    fn the_selected_namespace_reaches_the_box_when_it_is_a_plain_name() {
        let server = "https://api.cluster.example.test:6443";
        let directory = tempfile::tempdir().unwrap();
        let authority = directory.path().join("authority.pem");
        for (namespace, kept) in [("storefront-dev", true), ("Bad Name", false), ("-x", false)] {
            let payload = json!({"cluster_server": server, "cluster_namespace": namespace});
            let mut environment = std::collections::BTreeMap::new();
            from_payload(&payload)
                .unwrap()
                .apply(directory.path(), &authority, &mut environment)
                .unwrap();
            let written: Value =
                serde_json::from_slice(&std::fs::read(directory.path().join(CONFIG_FILE)).unwrap())
                    .unwrap();
            let selected = written["contexts"][0]["context"].get("namespace").cloned();
            assert_eq!(selected, kept.then(|| json!(namespace)), "{namespace}");
        }
    }

    #[test]
    fn a_reply_without_a_plain_server_has_no_cluster_view() {
        for payload in [
            json!({}),
            json!({"cluster_server": null}),
            json!({"cluster_server": "http://api.cluster.example.test:6443"}),
            json!({"cluster_server": "https://api.cluster.example.test"}),
            json!({"cluster_server": "https://api.cluster.example.test:0"}),
            json!({"cluster_server": "https://user@api.cluster.example.test:6443"}),
            json!({"cluster_server": "https://api.cluster.example.test/x:6443"}),
            json!({"cluster_server": "https://:6443"}),
        ] {
            assert_eq!(from_payload(&payload), None, "{payload}");
        }
    }
}
