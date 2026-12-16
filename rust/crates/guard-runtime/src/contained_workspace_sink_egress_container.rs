//! The box's view of the lent container engine (GSB-T223).
//!
//! The box's engine client talks to the broker over loopback TCP instead of
//! the person's socket, and every request it sends carries the session's
//! proxy credential, set as a header in a client configuration of the
//! box's own. The broker answers what the engine may do. Every variable that
//! would point the client at another engine, context or certificate is
//! cleared.

use std::path::Path;

use base64::Engine as _;
use serde_json::{json, Value};
use zeroize::Zeroizing;

/// Variables that would point the client elsewhere.
pub(super) const CLEARED: &[&str] = &[
    "DOCKER_CONTEXT",
    "DOCKER_TLS_VERIFY",
    "DOCKER_CERT_PATH",
    "DOCKER_TLS",
];
/// The directory under the box's private temp folder that holds its client
/// configuration.
const CONFIG_DIRECTORY: &str = "guard-container-client";

/// The engine view when the reply lends a container engine.
#[derive(PartialEq, Eq)]
pub(super) struct Container {
    port: u16,
    /// `Basic` credentials naming the session, as the broker reads them.
    authorization: Zeroizing<String>,
}

impl std::fmt::Debug for Container {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Container")
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

pub(super) fn from_payload(payload: &Value) -> Option<Container> {
    if payload.get("container_engine")?.as_bool() != Some(true) {
        return None;
    }
    let port = u16::try_from(payload.get("port")?.as_u64()?)
        .ok()
        .filter(|port| *port != 0)?;
    let userinfo = payload
        .get("proxy_url")?
        .as_str()?
        .strip_prefix("http://")?
        .rsplit_once('@')?
        .0;
    let plain = userinfo
        .split_once(':')
        .is_some_and(|(user, token)| !user.is_empty() && !token.is_empty())
        && userinfo.bytes().all(|byte| byte.is_ascii_graphic());
    if !plain {
        return None;
    }
    let encoded = base64::engine::general_purpose::STANDARD.encode(userinfo);
    Some(Container {
        port,
        authorization: Zeroizing::new(format!("Basic {encoded}")),
    })
}

impl Container {
    /// Point the box's engine client at the broker, with its configuration
    /// written under `private_tmp`.
    pub(super) fn apply(
        &self,
        private_tmp: &Path,
        environment: &mut std::collections::BTreeMap<String, String>,
    ) -> std::io::Result<()> {
        let directory = private_tmp.join(CONFIG_DIRECTORY);
        std::fs::create_dir_all(&directory)?;
        let config = json!({"HttpHeaders": {"Proxy-Authorization": self.authorization.as_str()}});
        let text = Zeroizing::new(config.to_string());
        write_private(&directory.join("config.json"), text.as_bytes())?;
        for name in CLEARED {
            environment.remove(*name);
        }
        environment.insert(
            "DOCKER_HOST".to_owned(),
            format!("tcp://127.0.0.1:{}", self.port),
        );
        environment.insert(
            "DOCKER_CONFIG".to_owned(),
            directory.to_string_lossy().into_owned(),
        );
        Ok(())
    }
}

#[cfg(unix)]
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)
}

#[cfg(not(unix))]
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    std::fs::write(path, bytes)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const PROXY: &str = "http://guard:synthetic-token@127.0.0.1:4100";

    #[test]
    fn a_lent_engine_points_the_client_at_the_broker() {
        let reply = json!({"port": 4100, "proxy_url": PROXY, "container_engine": true});
        let container = from_payload(&reply).expect("view");
        assert!(!format!("{container:?}").contains("synthetic-token"));
        let directory = tempfile::tempdir().expect("tmp");
        let mut environment = std::collections::BTreeMap::new();
        environment.insert("DOCKER_CONTEXT".to_owned(), "elsewhere".to_owned());
        container
            .apply(directory.path(), &mut environment)
            .expect("apply");
        assert_eq!(environment["DOCKER_HOST"], "tcp://127.0.0.1:4100");
        assert!(!environment.contains_key("DOCKER_CONTEXT"));
        let config =
            std::fs::read_to_string(Path::new(&environment["DOCKER_CONFIG"]).join("config.json"))
                .expect("config");
        let config: Value = serde_json::from_str(&config).expect("json");
        let header = config["HttpHeaders"]["Proxy-Authorization"]
            .as_str()
            .expect("header");
        let encoded = header.strip_prefix("Basic ").expect("basic");
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .expect("base64");
        assert_eq!(decoded, b"guard:synthetic-token");
    }

    #[test]
    fn no_engine_without_the_flag_a_port_and_credentials() {
        for reply in [
            json!({"port": 4100, "proxy_url": PROXY}),
            json!({"port": 4100, "proxy_url": PROXY, "container_engine": false}),
            json!({"port": 0, "proxy_url": PROXY, "container_engine": true}),
            json!({"port": 4100, "proxy_url": "http://127.0.0.1:4100", "container_engine": true}),
        ] {
            assert!(from_payload(&reply).is_none());
        }
    }
}
