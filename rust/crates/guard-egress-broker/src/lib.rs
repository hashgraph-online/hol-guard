//! HOL Guard's egress broker (Silent Sandbox, GSB-T065 to T078).
//!
//! A contained command has no network of its own. Its one route out is this
//! broker: an HTTP proxy on loopback that knows which session each
//! connection belongs to and decides where the connection may go.
//!
//! - A host the project already uses (its remotes, registries, harness
//!   provider and read catalog) is pinned and passes through as a tunnel.
//! - Any other host gets the web-read rule under the standard profile: the
//!   broker terminates TLS with a box-local authority and admits only a
//!   bounded `GET` or `HEAD` with no body. The strict profile refuses it.
//! - Local services are reached only on ports the user pinned. Guard's own
//!   ports and the broker itself are always refused.
//! - Names are resolved here, never in the box, and an answer that points at
//!   a private or local address is refused whole.
//!
//! Every refusal is one line the box can read, and every connection leaves
//! one audit event that names a pinned host but only digests an unknown one.

pub mod audit;
pub mod audit_chain;
pub mod audit_log;
pub mod authority;
mod authority_validity;
mod cloud_lend;
mod cloud_sign;
pub mod cluster_lend;
pub mod code_host;
mod code_host_graphql;
mod code_host_graphql_parse;
mod code_host_lend;
mod code_host_schema;
mod code_host_value;
pub mod container_lend;
mod container_owner;
mod container_policy;
pub mod credential;
pub mod custody;
pub mod database_lend;
mod database_relay;
mod database_statement;
mod database_wire;
pub mod discover;
pub mod effect_policy_file;
pub mod effect_release;
pub mod environment_file;
pub mod exchange;
#[doc(hidden)]
pub mod fuzz_entry;
pub mod gate;
pub mod host;
pub mod http_effect;
pub mod known_secret;
mod lend;
mod lend_screened;
mod limits;
pub mod outbox;
mod outbox_classify;
mod outbox_effect;
mod outbox_http;
mod outbox_queue;
pub mod outbox_remote;
mod outbox_serve;
mod outbox_staging;
mod outbox_wire;
mod package_effect;
pub mod pins;
pub mod policy;
pub mod registry_age;
mod registry_fetch;
mod registry_lend;
pub mod registry_pins;
mod registry_python_version;
pub mod registry_verdict;
pub mod request;
mod request_clock;
pub mod resolve;
mod response_frame;
mod response_screen;
pub mod self_check;
pub mod server;
pub mod session;
pub mod splice;
mod terminate;

pub use audit::{Audit, Event, NoAudit, Unwritable};
pub use audit_log::FileAudit;
pub use authority::{Authority, AuthorityError};
pub use cluster_lend::{Cluster, ClusterAuthentication};
pub use credential::{Credentials, Lent};
pub use database_lend::{database_name_is_plain, Database};
pub use effect_release::{EffectRelease, HeldEffect, Release};
pub use exchange::Exchanges;
pub use host::{Destination, Host};
pub use outbox::{LiteralScreen, Outbox, OutboxConfig};
pub use outbox_queue::Held;
pub use outbox_remote::{PinnedRemote, Remote, OUTBOX_HOST};
pub use pins::{PinInputs, PinSource, Pins};
pub use policy::{Context, Profile, Refusal, Route};
pub use registry_python_version::python_version;
pub use resolve::{Resolve, SystemResolver};
pub use server::{Broker, Completer, Config, Parts, Reserved};
pub use session::Session;

/// The TLS client configuration the broker uses toward real hosts: the
/// public web roots, the ring provider, HTTP/1.1 only.
pub fn public_upstream_tls() -> Result<std::sync::Arc<rustls::ClientConfig>, rustls::Error> {
    upstream_tls(rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    })
}

pub fn upstream_tls(
    roots: rustls::RootCertStore,
) -> Result<std::sync::Arc<rustls::ClientConfig>, rustls::Error> {
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(std::sync::Arc::new(config))
}
