//! The box's view of the lent database (GSB-T222).
//!
//! While the broker lends the person's database password, the box's database
//! client is pointed at the broker's own listener with the variables it reads
//! before any file. It names the same user and database, sends the session's
//! token as its password and skips TLS on the loopback hop: the broker signs
//! in to the real server itself, over verified TLS, and passes on only the
//! statements it can tell are reads.

use serde_json::Value;
use zeroize::Zeroizing;

const MAX_FIELD: usize = 63;
/// Variables that would send the client somewhere else or bring in settings
/// the broker did not choose.
const CLEARED: &[&str] = &["PGHOSTADDR", "PGSERVICE", "PGSERVICEFILE", "PGOPTIONS"];

/// The database part of a session reply.
#[derive(PartialEq, Eq)]
pub(super) struct Database {
    user: String,
    name: String,
    /// The broker's port and the session token the client signs in with.
    port: u16,
    token: Zeroizing<String>,
}

impl std::fmt::Debug for Database {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Database")
            .field("user", &self.user)
            .field("name", &self.name)
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

/// The database view when the reply names a lent database, with the token
/// the reply's proxy URL carries.
pub(super) fn from_payload(payload: &Value) -> Option<Database> {
    let server = payload.get("database_server")?;
    let field = |key: &str| {
        let value = server.get(key)?.as_str()?;
        // Any name the broker lends, as libpq reads it from the environment:
        // no control byte, and nothing it would take as a connection string.
        let plain = !value.is_empty()
            && value.len() <= MAX_FIELD
            && guard_egress_broker::database_name_is_plain(value);
        plain.then(|| value.to_owned())
    };
    let port = u16::try_from(payload.get("port")?.as_u64()?)
        .ok()
        .filter(|port| *port != 0)?;
    let token = payload
        .get("proxy_url")?
        .as_str()?
        .strip_prefix("http://")?
        .rsplit_once('@')?
        .0
        .split_once(':')?
        .1;
    let plain_token = !token.is_empty() && token.bytes().all(|byte| byte.is_ascii_graphic());
    Some(Database {
        user: field("user")?,
        name: field("name")?,
        port,
        token: Zeroizing::new(plain_token.then(|| token.to_owned())?),
    })
}

impl Database {
    /// Point the box's client at the broker.
    pub(super) fn apply(&self, environment: &mut std::collections::BTreeMap<String, String>) {
        for name in CLEARED {
            environment.remove(*name);
        }
        let port = self.port.to_string();
        for (name, value) in [
            ("PGHOST", "127.0.0.1"),
            ("PGPORT", port.as_str()),
            ("PGUSER", self.user.as_str()),
            ("PGDATABASE", self.name.as_str()),
            ("PGPASSWORD", self.token.as_str()),
            ("PGSSLMODE", "disable"),
            ("PGGSSENCMODE", "disable"),
        ] {
            environment.insert(name.to_owned(), value.to_owned());
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const PROXY: &str = "http://guard:synthetic-token@127.0.0.1:4100";

    fn reply(server: Value) -> Value {
        json!({"port": 4100, "proxy_url": PROXY, "database_server": server})
    }

    #[test]
    fn a_name_the_broker_lends_reaches_the_box() {
        let database =
            from_payload(&reply(json!({"user": "app$prod", "name": "orders db"}))).expect("view");
        let mut environment = std::collections::BTreeMap::new();
        database.apply(&mut environment);
        assert_eq!(environment["PGUSER"], "app$prod");
        assert_eq!(environment["PGDATABASE"], "orders db");
        assert!(
            from_payload(&reply(json!({"user": "reader", "name": "host=elsewhere"}))).is_none()
        );
        assert!(from_payload(&reply(json!({"user": "re\nader", "name": "orders"}))).is_none());
    }

    #[test]
    fn a_lent_database_points_the_client_at_the_broker() {
        let database =
            from_payload(&reply(json!({"user": "reader", "name": "inventory"}))).expect("view");
        assert!(!format!("{database:?}").contains("synthetic-token"));
        let mut environment = std::collections::BTreeMap::new();
        environment.insert("PGHOSTADDR".to_owned(), "192.0.2.10".to_owned());
        database.apply(&mut environment);
        assert_eq!(environment["PGHOST"], "127.0.0.1");
        assert_eq!(environment["PGPORT"], "4100");
        assert_eq!(environment["PGUSER"], "reader");
        assert_eq!(environment["PGDATABASE"], "inventory");
        assert_eq!(environment["PGPASSWORD"], "synthetic-token");
        assert_eq!(environment["PGSSLMODE"], "disable");
        assert!(!environment.contains_key("PGHOSTADDR"));
    }

    #[test]
    fn an_odd_reply_lends_no_view() {
        let server = json!({"user": "reader", "name": "inventory"});
        for payload in [
            json!({}),
            reply(Value::Null),
            reply(json!({"user": "reader"})),
            reply(json!({"user": "", "name": "inventory"})),
            reply(json!({"user": "a b", "name": "inventory"})),
            reply(json!({"user": "reader", "name": "x".repeat(64)})),
            json!({"port": 4100, "proxy_url": "http://127.0.0.1:4100", "database_server": server}),
            json!({"port": 0, "proxy_url": PROXY, "database_server": server}),
        ] {
            assert!(from_payload(&payload).is_none(), "{payload}");
        }
    }
}
