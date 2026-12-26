//! Whether a newer version of a connected browser driver may be offered.
//!
//! Guard never moves a driver's pin on its own. This module only reads the
//! public registry's document for the driver package and says what the
//! Browser area may offer: nothing, a newer version still inside the
//! cool-down, a newer version from the same publisher that one click may
//! re-pin, or a newer version from another publisher, or one whose publisher
//! cannot be compared, which is never offered in one click and can only be
//! pinned by hand with its own card.

use chrono::{DateTime, Duration, Utc};
use serde_json::{json, Map, Value};

/// How long a version must have been published before it is offered.
pub(crate) const COOL_DOWN_DAYS: i64 = 7;

/// One published version, as the registry document describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Release {
    pub(crate) version: String,
    pub(crate) published: Option<DateTime<Utc>>,
    /// The npm account that published this version.
    pub(crate) publisher: Option<String>,
    pub(crate) integrity: Option<String>,
}

/// What the Browser area may say about a pinned driver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum UpdateCheck {
    /// No newer stable version than the pin.
    Current,
    /// A newer version exists but is younger than the cool-down.
    Waiting {
        version: String,
        offered_after: DateTime<Utc>,
    },
    /// A newer version past the cool-down; one click may re-pin it only
    /// when `same_publisher` is `Some(true)`, else only a by-hand pin with
    /// its own card. `None` means the registry does not name the publisher
    /// of one of the two versions.
    Available {
        version: String,
        integrity: String,
        same_publisher: Option<bool>,
    },
}

/// The releases in a full npm registry document (`versions` and `time`).
pub(crate) fn releases(document: &Map<String, Value>) -> Vec<Release> {
    let times = document.get("time").and_then(Value::as_object);
    let Some(versions) = document.get("versions").and_then(Value::as_object) else {
        return Vec::new();
    };
    versions
        .iter()
        .map(|(version, manifest)| Release {
            version: version.clone(),
            published: times
                .and_then(|times| times.get(version))
                .and_then(Value::as_str)
                .and_then(|text| DateTime::parse_from_rfc3339(text).ok())
                .map(|time| time.with_timezone(&Utc)),
            publisher: manifest
                .pointer("/_npmUser/name")
                .and_then(Value::as_str)
                .map(str::to_owned),
            integrity: manifest
                .pointer("/dist/integrity")
                .and_then(Value::as_str)
                .filter(|value| value.starts_with("sha512-"))
                .map(str::to_owned),
        })
        .collect()
}

/// A stable `major.minor.patch` version as numbers; `None` for a
/// pre-release, build tag or anything else, which is never offered. A part
/// with a leading zero or more than nine digits is refused too: the registry
/// publishes no such version, and the connect page's address refuses it.
pub(crate) fn stable(version: &str) -> Option<[u64; 3]> {
    let mut parts = version.split('.');
    let mut numbers = [0_u64; 3];
    for number in &mut numbers {
        let part = parts.next()?;
        let digits = !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit());
        if !digits || part.len() > 9 || (part.len() > 1 && part.starts_with('0')) {
            return None;
        }
        *number = part.parse().ok()?;
    }
    parts.next().is_none().then_some(numbers)
}

/// Whether `version` names one release: a stable version, or an exact pre-release or build such as
/// `1.2.3-alpha.1`. A range or a tag names none.
pub(crate) fn exact_version(version: &str) -> bool {
    let (version, build) = match version.split_once('+') {
        Some((version, build)) => (version, Some(build)),
        None => (version, None),
    };
    let (core, pre) = match version.split_once('-') {
        Some((core, pre)) => (core, Some(pre)),
        None => (version, None),
    };
    let named = |text: &str| {
        text.split('.').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
    };
    stable(core).is_some() && pre.is_none_or(named) && build.is_none_or(named)
}

/// What to offer for a driver pinned at `pinned`. The newest stable version
/// past the cool-down wins; a newer one still inside it is reported as
/// waiting only when nothing is offered.
pub(crate) fn check(pinned: &str, releases: &[Release], now: DateTime<Utc>) -> UpdateCheck {
    let Some(current) = stable(pinned) else {
        return UpdateCheck::Current;
    };
    let pinned_publisher = releases
        .iter()
        .find(|release| release.version == pinned)
        .and_then(|release| release.publisher.as_deref());
    // A version without a publish time or an integrity value is never
    // offered: Guard could not apply the cool-down or record what it pins.
    let mut newer: Vec<(&Release, [u64; 3], DateTime<Utc>, &str)> = releases
        .iter()
        .filter_map(|release| {
            let numbers = stable(&release.version)?;
            let published = release.published?;
            let integrity = release.integrity.as_deref()?;
            (numbers > current).then_some((release, numbers, published, integrity))
        })
        .collect();
    newer.sort_by(|left, right| right.1.cmp(&left.1));
    let cool_down = Duration::days(COOL_DOWN_DAYS);
    if let Some((release, _, _, integrity)) = newer
        .iter()
        .find(|(_, _, published, _)| *published + cool_down <= now)
    {
        let same_publisher = pinned_publisher
            .zip(release.publisher.as_deref())
            .map(|(pinned, offered)| pinned == offered);
        return UpdateCheck::Available {
            version: release.version.clone(),
            integrity: (*integrity).to_owned(),
            same_publisher,
        };
    }
    newer
        .first()
        .map(|(release, _, published, _)| UpdateCheck::Waiting {
            version: release.version.clone(),
            offered_after: *published + cool_down,
        })
        .unwrap_or(UpdateCheck::Current)
}

impl UpdateCheck {
    /// The check as the dashboard and the CLI read it.
    pub(crate) fn to_json(&self) -> Value {
        match self {
            Self::Current => json!({"state": "current"}),
            Self::Waiting {
                version,
                offered_after,
            } => json!({
                "state": "waiting",
                "version": version,
                "offered_after": offered_after.to_rfc3339(),
            }),
            Self::Available {
                version,
                same_publisher,
                ..
            } => json!({
                "state": match same_publisher {
                    Some(true) => "available",
                    Some(false) => "publisher_changed",
                    None => "publisher_unknown",
                },
                "version": version,
                "same_publisher": same_publisher,
            }),
        }
    }
}

#[cfg(test)]
#[path = "browser_driver_update_tests.rs"]
mod tests;
