//! The fixture provider a live test run serves (PRD 8.3, BP-T179).
//!
//! Gauntlet runs exact-source release wheels, so the testkit is not there. A case starts a loopback
//! provider stub and sets `HOL_GUARD_PROVIDER_FIXTURE_ORIGIN` (see
//! `guard_provider_integrations::fixture_origin`) in the environment the resident and the hooks
//! start with. This module turns that into two things, and nothing else:
//!
//! - The served set: the shipped providers, plus the one embedded fixture manifest
//!   (`provider.fixture-shield`) when the variable holds a valid loopback origin. Nothing is read
//!   from disk, the fixture manifest is compiled the way a contributed one is, and a manifest that
//!   is not under the reserved fixture prefix is never added.
//! - The route a send takes: a shipped provider always goes to its pinned HTTPS hosts; the fixture
//!   provider goes to the loopback origin with the literal fixture key, never a stored secret, and
//!   has no route at all without the variable.
//!
//! The variable is read once per process. The decision path asks only for the served set; the
//! route is taken by the daemon's lookup pass and the connect and test routes.

use std::sync::OnceLock;

use guard_command::egress_caller::EgressPolicy;
use guard_command::provider_integration_compile::{
    compile_provider_integration, CompiledProviderIntegrationV1,
};
use guard_provider_integrations::client::{HttpProviderTransport, ProviderTransport};
use guard_provider_integrations::fixture_origin::{
    is_fixture_provider, route, FixtureOrigin, FixtureProviderTransport, ProviderRoute,
};

use crate::provider_integration_shipped::shipped_providers;

/// The fixture manifest. Its hosts are never contacted: the fixture route replaces them.
pub(crate) const FIXTURE_MANIFEST: &str = r#"{
  "schemaVersion": "guard.provider-integration.v1",
  "id": "provider.fixture-shield",
  "name": "Fixture Shield",
  "publisher": {"name": "HOL Guard test fixture", "url": "https://fixture-shield.example", "verified": false},
  "summary": "A loopback stand-in provider for live test runs. It never reaches a real host.",
  "surfaces": ["browser"],
  "auth": {
    "kind": "api-key",
    "header": "x-provider-key",
    "keyFormat": {"minLength": 24, "maxLength": 128, "charset": "base64url"},
    "obtainUrl": "https://fixture-shield.example/keys"
  },
  "hosts": ["api.fixture-shield.example"],
  "capabilities": [
    {
      "id": "browser.origin-reputation",
      "request": {
        "method": "POST",
        "path": "/v1/guard/origin",
        "body": {"origin": {"fact": "target.origin"}}
      },
      "response": {
        "verdict": {"pointer": "/verdict", "map": {"clean": "ok", "suspicious": "caution", "malicious": "danger"}},
        "reasonCodes": {
          "pointer": "/reasons",
          "allow": ["phishing", "malware", "new_domain", "typosquat"],
          "labels": {"phishing": "Reported for phishing", "new_domain": "Registered recently"}
        },
        "ttlSeconds": {"pointer": "/ttl", "min": 60, "max": 86400}
      },
      "shares": ["target.origin"]
    }
  ],
  "verify": {"method": "GET", "path": "/v1/guard/key"},
  "limits": {"timeoutMs": 1200, "maxResponseBytes": 16384, "maxRequestsPerMinute": 30},
  "privacyUrl": "https://fixture-shield.example/privacy",
  "termsUrl": "https://fixture-shield.example/terms"
}"#;

/// The fixture origin this process started with, read once.
pub fn fixture_origin() -> Option<FixtureOrigin> {
    static ORIGIN: OnceLock<Option<FixtureOrigin>> = OnceLock::new();
    *ORIGIN.get_or_init(FixtureOrigin::from_env)
}

/// The providers this process serves: the shipped set, plus the fixture provider when the process
/// started with a valid fixture origin.
pub fn served_providers() -> &'static [CompiledProviderIntegrationV1] {
    static SERVED: OnceLock<Vec<CompiledProviderIntegrationV1>> = OnceLock::new();
    SERVED.get_or_init(|| served_with(shipped_providers(), fixture_origin()))
}

/// The served set for `shipped` and a fixture origin.
pub(crate) fn served_with(
    shipped: &[CompiledProviderIntegrationV1],
    origin: Option<FixtureOrigin>,
) -> Vec<CompiledProviderIntegrationV1> {
    let mut served = shipped.to_vec();
    if origin.is_none() {
        return served;
    }
    let fixture = compile_provider_integration(FIXTURE_MANIFEST.as_bytes(), &[]).ok();
    if let Some(fixture) = fixture.filter(|fixture| {
        is_fixture_provider(&fixture.id) && served.iter().all(|shipped| shipped.id != fixture.id)
    }) {
        served.push(fixture);
    }
    served
}

/// Runs `send` with the transport `provider`'s route allows: the pinned HTTPS client, or the
/// loopback fixture transport. `None` when the provider has no route (a fixture provider without a
/// fixture origin); nothing is sent then.
pub fn with_route_transport<R>(
    provider: &CompiledProviderIntegrationV1,
    egress: &dyn EgressPolicy,
    origin: Option<FixtureOrigin>,
    send: &mut dyn FnMut(&dyn ProviderTransport) -> R,
) -> Option<R> {
    match route(&provider.id, origin)? {
        ProviderRoute::Pinned => Some(send(&HttpProviderTransport::new(
            provider.hosts.clone(),
            egress,
        ))),
        ProviderRoute::Fixture(origin) => {
            let transport = FixtureProviderTransport::new(&provider.id, origin, egress)?;
            Some(send(&transport))
        }
    }
}

#[cfg(test)]
#[path = "provider_integration_fixture_tests.rs"]
mod tests;
