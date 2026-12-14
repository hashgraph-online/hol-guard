//! The shipped cloud action packs, as the egress broker matches them
//! (GSB-T101).
//!
//! Only declarative HTTP actions carry a host, method and path the broker
//! can match. A pack names a class; the broker keeps whichever of that class
//! and its own built-in class is stricter, so a pack can only tighten.

use std::sync::{Arc, LazyLock};

use guard_command::cloud_pack::{CloudActionPack, Executor, Extractor};
use guard_command::cloud_pack_explain::shipped_packs;
use guard_egress_broker::http_effect::{PackCatalog, PackRoute};
use serde_json::Value;

static CATALOG: LazyLock<Arc<PackCatalog>> =
    LazyLock::new(|| Arc::new(PackCatalog::new(&routes(shipped_packs()))));

/// The catalog every broker session shares.
pub(crate) fn catalog() -> Arc<PackCatalog> {
    Arc::clone(&CATALOG)
}

/// The declarative HTTP actions of `packs`, in pack order.
pub(crate) fn routes(packs: &[CloudActionPack]) -> Vec<PackRoute> {
    packs
        .iter()
        .flat_map(|pack| pack.actions.iter())
        .filter_map(|action| {
            let Executor::DeclarativeHttp { request } = &action.executor else {
                return None;
            };
            let facts = &action.facts;
            Some(PackRoute {
                host: request.host.clone(),
                method: request.method.as_str().to_owned(),
                path: request.path.clone(),
                class: facts.class,
                reversible: constant(facts.reversibility.as_ref()) == Some("reversible"),
                // An environment the pack only knows from an argument may be
                // production; only a stated other environment is not.
                production: facts
                    .environment
                    .as_ref()
                    .is_some_and(|environment| constant(Some(environment)) != Some("non-production")),
            })
        })
        .collect()
}

fn constant(extractor: Option<&Extractor>) -> Option<&str> {
    match extractor {
        Some(Extractor::Const(Value::String(value))) => Some(value),
        _ => None,
    }
}

#[cfg(test)]
#[path = "guard_store_egress_packs_tests.rs"]
mod tests;
