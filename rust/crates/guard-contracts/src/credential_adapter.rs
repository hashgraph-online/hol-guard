//! Credential adapters (Silent Sandbox, GSB-T080).
//!
//! A contained run never holds a credential of the person it works for. The
//! egress broker holds it, and lends it on the one route the adapter names,
//! after it has read the request it lends it to. An adapter is the contract
//! for one credential family:
//!
//! * how the resident finds the credential on the host,
//! * which host paths hold it and so become secret-class for every box,
//! * what the box sees in its place, and
//! * how the broker applies the real credential to a request.
//!
//! The table is data. The broker and the resident read it; neither adds a
//! family the table does not name, and a family that is not turned on in the
//! broker gate is never discovered at all.

use serde::{Deserialize, Serialize};

/// One credential family. The broker gate names the families it lends.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CredentialFamilyV1 {
    /// Git over HTTPS to a repository remote's host.
    GitHttps,
    /// The code host's REST and GraphQL API, for the repositories the
    /// workspace's remotes name on that host.
    CodeHostApi,
    /// Private package registries the person's own package manager
    /// configuration authenticates to.
    PackageRegistry,
    /// A cloud provider's request-signed API, for the static key pair the
    /// person's own cloud CLI configuration holds (GSB-T220).
    CloudCli,
    /// A cluster's API server, for the token or client certificate the
    /// person's own cluster client configuration holds (GSB-T221).
    ClusterApi,
    /// A remote database, for the password the person's own database
    /// password file holds (GSB-T222).
    RemoteDatabase,
    /// The person's own container engine, for the socket the engine's
    /// client reaches it on (GSB-T223). It holds no secret, but every
    /// request through it acts on the host.
    ContainerEngine,
}

/// Where the resident finds the credential.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CredentialDiscoveryV1 {
    /// `git credential fill` for the remote's host, run by the resident
    /// outside any repository, with prompts off, so only the person's own
    /// system and global configuration choose the helper.
    GitCredentialHelper,
    /// The person's own npm configuration under the home folder: a
    /// `//host/path/:_authToken=` line for a registry the workspace or home
    /// configuration pins. Workspace files are never read for a credential:
    /// the box can write them.
    RegistryConfiguration,
    /// The default profile of the person's own cloud CLI credentials file
    /// under the home folder: a static key pair, with a session token when
    /// the profile holds one. A profile that runs a process or reads a
    /// single sign-on cache lends nothing. Workspace files are never read.
    CloudCredentialsFile,
    /// The current context of the person's own cluster client configuration
    /// file under the home folder: a static token or an inline client
    /// certificate, for a server named by host name and verified against
    /// the cluster authority the file carries inline. A context that runs a
    /// process, names a file, or skips verification lends nothing. Neither
    /// the workspace nor an environment variable names the file.
    ClusterConfiguration,
    /// The one entry of the database password file under the home folder
    /// that names its host, port, database and user outright, for a server
    /// named by host name. A file with no such entry, or more than one,
    /// lends nothing. The server's own authority file is used when the
    /// person keeps one, and the public web roots otherwise.
    DatabasePasswordFile,
    /// The engine socket the client's current context names under the home
    /// folder, or the system socket when no other context is current. A
    /// context that reaches the engine over the network lends nothing.
    ContainerEngineSocket,
}

/// What a box sees in place of the credential.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum BoxViewV1 {
    /// Nothing at all: the box's request carries no credential, and the
    /// broker adds one after the request passes the adapter's rule.
    Nothing,
    /// A fixed placeholder token in the variables the vendor CLI reads, so
    /// the CLI runs unmodified. The placeholder grants nothing: the broker
    /// removes every credential header the box sends before the request
    /// leaves.
    PlaceholderToken,
    /// An npm `_authToken` placeholder for each lent registry path, set in
    /// the box's environment. Environment settings outrank the files, so
    /// npm sends the placeholder, which the broker removes.
    PlaceholderRegistryConfiguration,
    /// A fixed placeholder key pair in the variables the cloud CLI reads
    /// first, so the CLI signs every request with a key that grants
    /// nothing. The broker discards that signature and signs again.
    PlaceholderSigningKey,
    /// A cluster client configuration in the box's private directory, named
    /// by the variable the client reads first: the same server, the box
    /// authority as its certificate authority, and a placeholder token.
    PlaceholderClusterConfiguration,
    /// Connection settings that point the database client at the broker,
    /// with the session token as its password. The real server, password
    /// and password file are absent.
    PlaceholderDatabaseConnection,
    /// A client configuration that points the engine client at the broker
    /// and names the session in a header it sends with every request. The
    /// engine socket is absent.
    PlaceholderContainerEngine,
}

/// How the broker applies the credential to a request it lends it to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CredentialApplicationV1 {
    /// An `Authorization: Basic` header built from the user name and secret
    /// the helper returned. Every credential header the box sent is removed
    /// first.
    BasicAuthorization,
    /// An `Authorization: Bearer` header carrying the secret the helper
    /// returned for the code host. Every credential header the box sent is
    /// removed first, on every request to the API host, lent or not.
    BearerAuthorization,
    /// `Authorization: Bearer` carrying the npm token. Every credential
    /// header the box sent is removed first, on every request to the
    /// registry host, lent or not.
    RegistryAuthorization,
    /// The request is signed again with the real key pair (signature
    /// version 4), for the region and service the box's own signature
    /// names. Every credential and signing header the box sent is removed
    /// first, on every request to a cloud API host, lent or not.
    RequestSigning,
    /// The token as `Authorization: Bearer`, or the client certificate on
    /// the broker's own TLS connection, which it verifies against the
    /// cluster's authority alone. The box's `Authorization` header is
    /// removed first, on every request to the server, lent or not.
    ClusterAuthentication,
    /// The broker signs in to the server itself, with SCRAM or a password
    /// over TLS it verified, and with read-only transactions by default.
    DatabaseSignIn,
    /// The broker passes each request it allows to the engine socket and
    /// labels what the box creates as the session's own.
    ContainerEngineRelay,
}

/// The requests a family lends its credential to. A held effect to the same
/// host is refused; any other request is forwarded as the box sent it, with
/// no credential added.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum LentRoutesV1 {
    /// Smart-HTTP fetch: `GET …/info/refs?service=git-upload-pack` and
    /// `POST …/git-upload-pack`. A push (`git-receive-pack`) is a held
    /// effect and is refused until the outbox carries it.
    GitFetch,
    /// The code-host API policy (`code_host.rs`) on the repositories the
    /// remotes name: reads, opening or updating a pull request, and a
    /// comment. Every other write it admits, and every write it refuses, is
    /// a held effect; a refused read goes on with no credential.
    CodeHostPolicy,
    /// Package reads under the configured registry path: `GET` and `HEAD`.
    /// npm's audit `POST` goes on with no credential, as does a read of the
    /// registry's account or token endpoints. Every other request (publish,
    /// unpublish, tag, owner, access, login, token) is a held effect.
    RegistryReads,
    /// Reads: an action named as a describe, list, get, head or lookup, or
    /// a `GET` or `HEAD` to a REST service, on the provider's regional or
    /// global API hosts. An action that returns or mints a secret, and
    /// every other request, is a held effect.
    CloudReads,
    /// Reads: a `GET` or `HEAD` of the API's own paths, watches included. A
    /// read of secrets, an exec, attach, port-forward or proxy call, a
    /// connection upgrade, and every other request is a held effect.
    ClusterReads,
    /// Statements the broker reads as reads, and plain transaction control.
    /// A drop, truncate, unbounded delete or update, any other write, a
    /// setting and every statement it cannot read is a held effect.
    DatabaseReads,
    /// Reads, and requests on containers the session created. A mount
    /// outside the workspace, privileged mode, host namespaces, devices,
    /// added capabilities, relaxed security options, image pushes, builds,
    /// deletes of anything the session did not create, and every request it
    /// does not know are held effects.
    ContainerRequests,
}

/// What a box's git does with an SSH remote of a host the family covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SshRemotesV1 {
    /// `git@host:path` and `ssh://git@host/path` become `https://host/path`
    /// in the box's own Git configuration, so the fetch reaches the broker
    /// and the family's lent credential. The box reads no private key and
    /// reaches no SSH agent; any other SSH remote has no route out.
    FetchOverHttps,
    /// The family has no SSH form; SSH remotes are left as they are.
    Unchanged,
}

/// The contract for one family.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct CredentialAdapterV1 {
    pub family: CredentialFamilyV1,
    pub discovery: CredentialDiscoveryV1,
    /// Paths under the home folder that hold this family's credential. Every
    /// box treats them as secret-class: no read, no write.
    pub secret_class_paths: &'static [&'static str],
    pub box_view: BoxViewV1,
    pub application: CredentialApplicationV1,
    pub lent_routes: LentRoutesV1,
    pub ssh_remotes: SshRemotesV1,
}

/// Every adapter the broker knows.
pub const CREDENTIAL_ADAPTERS_V1: &[CredentialAdapterV1] = &[
    CredentialAdapterV1 {
        family: CredentialFamilyV1::GitHttps,
        discovery: CredentialDiscoveryV1::GitCredentialHelper,
        // The plain-text store `git credential-store` keeps, in both of the
        // places it reads, and the cache daemon's socket directory.
        secret_class_paths: &[
            ".git-credentials",
            ".config/git/credentials",
            ".cache/git/credential",
            ".git-credential-cache",
        ],
        box_view: BoxViewV1::Nothing,
        application: CredentialApplicationV1::BasicAuthorization,
        lent_routes: LentRoutesV1::GitFetch,
        ssh_remotes: SshRemotesV1::FetchOverHttps,
    },
    CredentialAdapterV1 {
        family: CredentialFamilyV1::CodeHostApi,
        // The helper's answer for the code host's Git host: the same account
        // the person's own `git` and `gh` use.
        discovery: CredentialDiscoveryV1::GitCredentialHelper,
        // Where the vendor CLI keeps its own token when no keychain holds it.
        secret_class_paths: &[".config/gh/hosts.yml"],
        box_view: BoxViewV1::PlaceholderToken,
        application: CredentialApplicationV1::BearerAuthorization,
        lent_routes: LentRoutesV1::CodeHostPolicy,
        ssh_remotes: SshRemotesV1::Unchanged,
    },
    CredentialAdapterV1 {
        family: CredentialFamilyV1::PackageRegistry,
        discovery: CredentialDiscoveryV1::RegistryConfiguration,
        secret_class_paths: &[".npmrc"],
        box_view: BoxViewV1::PlaceholderRegistryConfiguration,
        application: CredentialApplicationV1::RegistryAuthorization,
        lent_routes: LentRoutesV1::RegistryReads,
        ssh_remotes: SshRemotesV1::Unchanged,
    },
    CredentialAdapterV1 {
        family: CredentialFamilyV1::CloudCli,
        discovery: CredentialDiscoveryV1::CloudCredentialsFile,
        // The key pair file and the configuration that can name a process
        // or a single sign-on session for the same profiles.
        secret_class_paths: &[".aws/credentials", ".aws/config"],
        box_view: BoxViewV1::PlaceholderSigningKey,
        application: CredentialApplicationV1::RequestSigning,
        lent_routes: LentRoutesV1::CloudReads,
        ssh_remotes: SshRemotesV1::Unchanged,
    },
    CredentialAdapterV1 {
        family: CredentialFamilyV1::ClusterApi,
        discovery: CredentialDiscoveryV1::ClusterConfiguration,
        // The default client configuration, which holds the token or key.
        secret_class_paths: &[".kube/config"],
        box_view: BoxViewV1::PlaceholderClusterConfiguration,
        application: CredentialApplicationV1::ClusterAuthentication,
        lent_routes: LentRoutesV1::ClusterReads,
        ssh_remotes: SshRemotesV1::Unchanged,
    },
    CredentialAdapterV1 {
        family: CredentialFamilyV1::RemoteDatabase,
        discovery: CredentialDiscoveryV1::DatabasePasswordFile,
        // The password file, and the service file that can name one.
        secret_class_paths: &[".pgpass", ".pg_service.conf"],
        box_view: BoxViewV1::PlaceholderDatabaseConnection,
        application: CredentialApplicationV1::DatabaseSignIn,
        lent_routes: LentRoutesV1::DatabaseReads,
        ssh_remotes: SshRemotesV1::Unchanged,
    },
    CredentialAdapterV1 {
        family: CredentialFamilyV1::ContainerEngine,
        discovery: CredentialDiscoveryV1::ContainerEngineSocket,
        // The client configuration, which can hold registry logins, and the
        // contexts that name other engines.
        secret_class_paths: &[".docker/config.json", ".docker/contexts"],
        box_view: BoxViewV1::PlaceholderContainerEngine,
        application: CredentialApplicationV1::ContainerEngineRelay,
        lent_routes: LentRoutesV1::ContainerRequests,
        ssh_remotes: SshRemotesV1::Unchanged,
    },
];

/// The adapter for `family`.
pub fn credential_adapter_v1(family: CredentialFamilyV1) -> Option<&'static CredentialAdapterV1> {
    CREDENTIAL_ADAPTERS_V1
        .iter()
        .find(|adapter| adapter.family == family)
}

#[cfg(test)]
#[path = "credential_adapter_tests.rs"]
mod tests;
