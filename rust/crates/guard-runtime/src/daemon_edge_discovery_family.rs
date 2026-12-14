//! The two discovery path families. `v1` serves `command.` and `mcp.`
//! placements and keeps doing so; `v2` also serves `browser.` and
//! `provider.` placements and drops a placement whose namespace this build
//! does not know. Each family has its own upstream paths, projector schema
//! and snapshot cache; both share the origin, the size and time bounds, the
//! settings, the opt-out and the rollback switch.

use std::sync::Mutex;

use super::Snapshot;

static CACHE_V1: Mutex<Option<Snapshot>> = Mutex::new(None);
static CACHE_V2: Mutex<Option<Snapshot>> = Mutex::new(None);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::daemon_edge) enum Family {
    V1,
    V2,
}

pub(in crate::daemon_edge) const LOCAL_PLACEMENTS: &str = "/v1/discovery/extensions/placements";
pub(in crate::daemon_edge) const LOCAL_RENDERS: &str = "/v1/discovery/extensions/renders";
pub(in crate::daemon_edge) const LOCAL_EVENTS: &str = "/v1/discovery/extensions/events";
pub(in crate::daemon_edge) const LOCAL_V2_PLACEMENTS: &str =
    "/v1/discovery/extensions/v2/placements";
pub(in crate::daemon_edge) const LOCAL_V2_RENDERS: &str = "/v1/discovery/extensions/v2/renders";
pub(in crate::daemon_edge) const LOCAL_V2_EVENTS: &str = "/v1/discovery/extensions/v2/events";

impl Family {
    /// The family whose local placements route is `path`.
    pub(in crate::daemon_edge) fn of_placements(path: &str) -> Option<Self> {
        match path {
            LOCAL_PLACEMENTS => Some(Self::V1),
            LOCAL_V2_PLACEMENTS => Some(Self::V2),
            _ => None,
        }
    }

    /// The upstream path a local render or event route relays to.
    pub(in crate::daemon_edge) fn relay_upstream(path: &str) -> Option<&'static str> {
        match path {
            LOCAL_RENDERS => Some("/api/guard/extensions/discovery/v1/renders"),
            LOCAL_EVENTS => Some("/api/guard/extensions/discovery/v1/events"),
            LOCAL_V2_RENDERS => Some("/api/guard/extensions/discovery/v2/renders"),
            LOCAL_V2_EVENTS => Some("/api/guard/extensions/discovery/v2/events"),
            _ => None,
        }
    }

    pub(in crate::daemon_edge) fn placements_upstream(self) -> &'static str {
        match self {
            Self::V1 => "/api/guard/extensions/discovery/v1/placements",
            Self::V2 => "/api/guard/extensions/discovery/v2/placements",
        }
    }

    /// The projector request schema, which selects the snapshot contract.
    pub(in crate::daemon_edge) fn request_schema(self) -> &'static str {
        match self {
            Self::V1 => "guard-discovery-project-request.v1",
            Self::V2 => "guard-discovery-project-request.v2",
        }
    }

    /// One cache per family, each under its own lock, so a v2 poll never
    /// serves a v1 snapshot or the other way round.
    pub(in crate::daemon_edge) fn cache(self) -> &'static Mutex<Option<Snapshot>> {
        match self {
            Self::V1 => &CACHE_V1,
            Self::V2 => &CACHE_V2,
        }
    }
}
