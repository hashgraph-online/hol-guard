//! The effect class registry (GSB-T100, GSB-T103).
//!
//! The catalog is data: `contracts/effects/classes.v1.json` lists every
//! built-in class with its tier, conditions, target kind and preview fields.
//! [`EffectRegistry::compile`] is the one step that turns class documents
//! into the registry the broker and the explain command read, and it is
//! where S8 holds: a contributed class may only tighten a built-in one, and
//! may never add a class that asks nobody.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::canonical_json::write_canonical_json;
use crate::effect_model::{EffectClassId, EffectClassSource, EffectClassV1, EffectTier, Sha256Hex};

const BUILT_IN: &str = include_str!("../../../../contracts/effects/classes.v1.json");
/// The most classes one registry holds, built-in and contributed together.
pub const MAX_EFFECT_CLASSES: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EffectRegistrySchemaVersion {
    #[serde(rename = "guard.effect-registry.v1")]
    V1,
}

/// The registry document (`effect-registry.v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EffectRegistryV1 {
    pub schema_version: EffectRegistrySchemaVersion,
    pub classes: Vec<EffectClassV1>,
}

/// Why a set of class documents does not compile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistryError {
    /// The document does not parse as a registry.
    Document,
    /// A class breaks its own schema rules.
    Class(String, &'static str),
    /// Two classes in one set share an id.
    Duplicate(String),
    /// The built-in set has no `unknown` class.
    MissingUnknown,
    /// More than [`MAX_EFFECT_CLASSES`] classes.
    TooMany,
    /// A class in the built-in set says it is a contribution, or the reverse.
    Source(String),
    /// S8: a contribution sets a tier below the built-in one.
    Lowers(String),
    /// S8: a contribution changes what a built-in class is about (its area
    /// or target), lets policy relax it, or drops one of its conditions.
    Redefines(String),
    /// S8: a contribution adds a class that asks nobody, or one policy may relax.
    GrantsAuthority(String),
}

/// A compiled catalog: every class by id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectRegistry {
    classes: BTreeMap<EffectClassId, EffectClassV1>,
}

static BUILT_IN_REGISTRY: LazyLock<EffectRegistry> = LazyLock::new(|| {
    // The shipped file is checked by the test suite; one that does not
    // compile is a build defect, never an input error.
    EffectRegistry::from_documents(BUILT_IN, &[]).expect("the built-in effect registry compiles")
});

impl EffectRegistry {
    /// The registry this build ships, with no contributions.
    pub fn built_in() -> &'static Self {
        &BUILT_IN_REGISTRY
    }

    /// Parse a registry document and compile it with `contributed` on top.
    pub fn from_documents(
        built_in: &str,
        contributed: &[EffectClassV1],
    ) -> Result<Self, RegistryError> {
        let document: EffectRegistryV1 =
            serde_json::from_str(built_in).map_err(|_| RegistryError::Document)?;
        Self::compile(&document.classes, contributed)
    }

    /// The compiler step. Built-in classes are checked and indexed, then each
    /// contributed class either tightens the built-in class with its id or
    /// adds a new held or denied class.
    pub fn compile(
        built_in: &[EffectClassV1],
        contributed: &[EffectClassV1],
    ) -> Result<Self, RegistryError> {
        if built_in.len() + contributed.len() > MAX_EFFECT_CLASSES {
            return Err(RegistryError::TooMany);
        }
        let mut classes = BTreeMap::new();
        for class in built_in {
            checked(class, EffectClassSource::BuiltIn)?;
            if classes.insert(class.id.clone(), class.clone()).is_some() {
                return Err(RegistryError::Duplicate(class.id.as_str().to_owned()));
            }
        }
        if !classes.contains_key(&EffectClassId::unknown()) {
            return Err(RegistryError::MissingUnknown);
        }
        let mut seen = BTreeMap::new();
        for class in contributed {
            checked(class, EffectClassSource::Contribution)?;
            if seen.insert(class.id.clone(), ()).is_some() {
                return Err(RegistryError::Duplicate(class.id.as_str().to_owned()));
            }
            match classes.get(&class.id) {
                Some(base) => tightens(base, class)?,
                None => adds_nothing_silent(class)?,
            }
            classes.insert(class.id.clone(), class.clone());
        }
        Ok(Self { classes })
    }

    pub fn get(&self, id: &str) -> Option<&EffectClassV1> {
        let id = EffectClassId::try_from(id.to_owned()).ok()?;
        self.classes.get(&id)
    }

    /// The tier for a class id. An id the registry does not hold is
    /// `unknown`'s tier, so a missing entry never asks less.
    pub fn tier(&self, id: &str) -> EffectTier {
        self.get(id)
            .or_else(|| self.classes.get(&EffectClassId::unknown()))
            .map_or(EffectTier::Denied, |class| class.tier)
    }

    pub fn classes(&self) -> impl Iterator<Item = &EffectClassV1> {
        self.classes.values()
    }

    pub fn len(&self) -> usize {
        self.classes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.classes.is_empty()
    }

    /// A digest over the compiled classes in id order, so a decision can
    /// name the catalog it was made under.
    pub fn digest(&self) -> Sha256Hex {
        let classes: Vec<_> = self.classes.values().collect();
        let mut out = Vec::new();
        // Every field is a string, a bool or a list of them; canonical JSON
        // cannot fail on that shape.
        if write_canonical_json(&json!({"classes": classes}), &mut out).is_err() {
            out.clear();
        }
        Sha256Hex::of(&out)
    }
}

fn checked(class: &EffectClassV1, source: EffectClassSource) -> Result<(), RegistryError> {
    let id = || class.id.as_str().to_owned();
    class
        .check()
        .map_err(|reason| RegistryError::Class(id(), reason))?;
    if class.source != source {
        return Err(RegistryError::Source(id()));
    }
    Ok(())
}

/// S8 for a contribution that names a built-in class.
fn tightens(base: &EffectClassV1, class: &EffectClassV1) -> Result<(), RegistryError> {
    let id = || class.id.as_str().to_owned();
    if !EffectTier::contribution_may_set(base.tier, class.tier) {
        return Err(RegistryError::Lowers(id()));
    }
    let keeps_conditions = base
        .conditions
        .iter()
        .all(|condition| class.conditions.iter().any(|c| c.id == condition.id));
    if class.area != base.area
        || class.target != base.target
        || (class.relaxable && !base.relaxable)
        || !keeps_conditions
    {
        return Err(RegistryError::Redefines(id()));
    }
    Ok(())
}

/// S8 for a contribution that adds a class: it may only hold or deny.
fn adds_nothing_silent(class: &EffectClassV1) -> Result<(), RegistryError> {
    if class.tier.asks_nobody() || class.relaxable {
        return Err(RegistryError::GrantsAuthority(class.id.as_str().to_owned()));
    }
    Ok(())
}

#[cfg(test)]
#[path = "effect_registry_tests.rs"]
mod tests;
