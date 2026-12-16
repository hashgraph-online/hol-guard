//! The exact version a browser driver's entry is pinned to, and the card a
//! person sees before choosing a version by hand.
//!
//! Connecting pins the version Guard ships with by default. A person may pin
//! any other published stable version; Guard reads that version's integrity,
//! publish time and publisher from the public registry so the record names
//! exactly what was chosen and the card can say when the version is younger
//! than the cool-down or came from another publisher. Nothing here moves a
//! pin: the dashboard writes only after the person confirms the card.

use chrono::{DateTime, Duration, Utc};
use guard_command::egress_broker::EgressScope;
use serde_json::{json, Map, Value};

use crate::browser_driver_connect::{Driver, Failure};
use crate::browser_driver_update::{releases, stable, Release, COOL_DOWN_DAYS};
use crate::managed_policy_load::ManagedPolicySource;
use crate::supply_chain_eval_caller::CallerEgressFulfilment;
use crate::supply_chain_eval_rounds::CallerEgress;

/// The registry budget for a document a person waits on.
const REGISTRY_SECONDS: f64 = 10.0;

/// The exchanges one read can need: the first and the transport's two
/// gateway retries.
const REGISTRY_ROUNDS: usize = 3;

/// A version to pin and what Guard knows about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Pin {
    pub(crate) version: String,
    pub(crate) integrity: String,
    /// When the registry says the version was published; unknown for the
    /// version Guard ships with, which Guard vouches for itself.
    pub(crate) published: Option<DateTime<Utc>>,
    /// Whether the version came from the publisher of the version Guard
    /// ships with; `None` when the registry did not say.
    pub(crate) same_publisher: Option<bool>,
}

impl Pin {
    /// The version Guard ships with.
    pub(crate) fn shipped(driver: &Driver) -> Self {
        Self {
            version: driver.version().to_owned(),
            integrity: driver.integrity().to_owned(),
            published: None,
            same_publisher: Some(true),
        }
    }

    /// Whether this is the version Guard ships with.
    pub(crate) fn is_shipped(&self, driver: &Driver) -> bool {
        self.version == driver.version() && self.integrity == driver.integrity()
    }

    /// What the person should weigh before pinning this version by hand.
    pub(crate) fn warnings(&self, now: DateTime<Utc>) -> Vec<String> {
        let mut warnings = Vec::new();
        if let Some(published) = self.published {
            if published + Duration::days(COOL_DOWN_DAYS) > now {
                warnings.push(format!(
                    "Version {} was published less than {COOL_DOWN_DAYS} days ago. Guard waits \
                     {COOL_DOWN_DAYS} days before offering a version, so a bad release has time \
                     to be reported and pulled.",
                    self.version
                ));
            }
        }
        match self.same_publisher {
            Some(false) => warnings.push(format!(
                "Version {} was published by a different npm account than the version Guard \
                 ships with. Check that the package has not changed hands before you pin it.",
                self.version
            )),
            None => warnings.push(format!(
                "The registry does not say who published version {}.",
                self.version
            )),
            Some(true) => {}
        }
        warnings
    }

    /// The pin as the CLI and the dashboard show it.
    pub(crate) fn to_json(&self, driver: &Driver, now: DateTime<Utc>) -> Value {
        json!({
            "version": self.version,
            "integrity": self.integrity,
            "shipped": self.is_shipped(driver),
            "published_at": self.published.map(|time| time.to_rfc3339()),
            "same_publisher": self.same_publisher,
            "warnings": self.warnings(now),
        })
    }
}

/// `version` of `driver` from a full registry document. Only a published
/// stable version with a `sha512` integrity value can be pinned.
pub(crate) fn from_document(
    driver: &Driver,
    version: &str,
    document: &Map<String, Value>,
) -> Result<Pin, Failure> {
    exact(version)?;
    let all = releases(document);
    let shipped_publisher = publisher(&all, driver.version());
    let release = all
        .iter()
        .find(|release| release.version == version)
        .ok_or_else(|| {
            Failure::new(
                "version_unknown",
                "The registry has no such version of this driver.",
            )
        })?;
    let integrity = release.integrity.clone().ok_or_else(|| {
        Failure::new(
            "version_unverifiable",
            "The registry gives no sha512 integrity value for this version, so Guard \
             cannot record what it pins.",
        )
    })?;
    let same_publisher = match (shipped_publisher, release.publisher.as_deref()) {
        (Some(shipped), Some(chosen)) => Some(shipped == chosen),
        _ => None,
    };
    Ok(Pin {
        version: version.to_owned(),
        integrity,
        published: release.published,
        same_publisher,
    })
}

/// Refuse a version that is not one exact stable version.
fn exact(version: &str) -> Result<(), Failure> {
    if stable(version).is_some() {
        return Ok(());
    }
    Err(Failure::new(
        "version_invalid",
        "Pin an exact version such as 1.2.3. Tags, ranges and pre-releases can change \
         under the pin.",
    ))
}

fn publisher<'a>(releases: &'a [Release], version: &str) -> Option<&'a str> {
    releases
        .iter()
        .find(|release| release.version == version)
        .and_then(|release| release.publisher.as_deref())
}

/// Reads the full public registry document of a driver's package.
pub(crate) type Registry<'a> = &'a dyn Fn(&Driver) -> Option<Map<String, Value>>;

/// The pin a request names for the driver called `driver_name`. No version,
/// or a driver Guard does not know, is `None`: the plan then keeps the
/// shipped version or refuses the driver. The shipped version needs no
/// registry read, and neither does text that is not an exact version; any
/// other version is read through `registry`.
pub(crate) fn requested(
    driver_name: &str,
    version: Option<&str>,
    registry: Registry<'_>,
) -> Result<Option<Pin>, Failure> {
    let (Some(version), Some(driver)) =
        (version, crate::browser_driver_connect::driver(driver_name))
    else {
        return Ok(None);
    };
    if version == driver.version() {
        return Ok(Some(Pin::shipped(driver)));
    }
    exact(version)?;
    let document = registry(driver).ok_or_else(|| {
        Failure::new(
            "registry_unavailable",
            "Guard could not read the package registry. Try again in a moment.",
        )
    })?;
    from_document(driver, version, &document).map(Some)
}

/// The full public registry document for the driver's package, read under
/// the machine's managed network policy. `None` when the registry did not
/// answer, or when that policy refuses it or cannot be read.
pub(crate) fn registry_document(driver: &Driver) -> Option<Map<String, Value>> {
    let policy = CallerEgressFulfilment::resolve_policy(&ManagedPolicySource::native()).ok()?;
    registry_document_through(driver, &mut CallerEgressFulfilment::new(&policy))
}

/// Reads the document until every exchange it makes has an answer. The
/// transport only asks for an exchange; `caller` performs it.
fn registry_document_through(
    driver: &Driver,
    caller: &mut dyn CallerEgress,
) -> Option<Map<String, Value>> {
    for round in 0..=REGISTRY_ROUNDS {
        let spool_dir = caller.spool_dir().to_str().filter(|dir| !dir.is_empty());
        let scope = EgressScope::enter_in_process(caller.supplied(), spool_dir).ok()?;
        let document = fetch_document(driver);
        let needs = scope.finish();
        if needs.is_empty() {
            return document;
        }
        if round < REGISTRY_ROUNDS {
            caller.fulfil(&needs).ok()?;
        }
    }
    None
}

fn fetch_document(driver: &Driver) -> Option<Map<String, Value>> {
    let url = format!(
        "https://registry.npmjs.org/{}",
        driver.package().replace('/', "%2f")
    );
    guard_command::registry_metadata_transport::fetch_registry_metadata_within(
        &url,
        "application/json",
        REGISTRY_SECONDS,
    )
    .map(|document| document.object)
}

#[cfg(test)]
#[path = "browser_driver_pin_tests.rs"]
mod tests;
