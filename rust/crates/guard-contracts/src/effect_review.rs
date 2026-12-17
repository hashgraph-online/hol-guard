//! Reviews raised at an effect boundary (GSB-T111 to T113).
//!
//! In enforced mode a review binds the effect, not the text that led to it.
//! Allow once binds the effect digest and is spent by that one effect. Always
//! allow binds the effect key: class, target, credential and the verified
//! conditions. A saved answer covers an effect only of the same class and the
//! same key, so Always allow on a routine push never covers a force push to
//! the same remote. On advisory hosts the exact-action tokens apply unchanged.

use serde::{Deserialize, Serialize};

use crate::effect_model::{EffectClassId, EffectTier, Sha256Hex};

pub const EFFECT_REVIEW_SCHEMA: &str = "guard.effect-review.v1";

/// The most preview lines a review carries: one per ref of the largest push
/// the outbox accepts.
pub const MAX_PREVIEW_ITEMS: usize = 64;
/// The most bytes in one preview text.
pub const MAX_PREVIEW_TEXT: usize = 512;

/// The two choices every effect review offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EffectChoiceV1 {
    /// Binds the effect digest; spent by the one effect it names.
    AllowOnce,
    /// Binds the effect key; honored until removed or the key changes.
    AlwaysAllow,
}

impl EffectChoiceV1 {
    /// Both choices, narrowest first. The card preselects the first.
    pub const ALL: [EffectChoiceV1; 2] = [EffectChoiceV1::AllowOnce, EffectChoiceV1::AlwaysAllow];
}

/// Why a review exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EffectReviewKindV1 {
    /// A held crossing waits for an answer.
    Held,
    /// A denial that policy could permit; recorded, nothing waits on it.
    Proposal,
}

/// What the effect would do, from the data the broker staged. Never the
/// text of the command that led to it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EffectPreviewV1 {
    /// The destination: a remote's label or a host name.
    pub destination: String,
    /// The operation, such as `push` or an HTTP method.
    pub operation: String,
    /// The concrete changes, one per line: ref updates, a request path.
    pub items: Vec<String>,
}

impl EffectPreviewV1 {
    /// A preview bounded for storage and display. Longer text is cut on a
    /// character boundary. When items are left out, the last line says how
    /// many, so a partial preview never reads as the whole change.
    pub fn bounded(destination: &str, operation: &str, items: &[String]) -> Self {
        let shown = if items.len() > MAX_PREVIEW_ITEMS {
            MAX_PREVIEW_ITEMS - 1
        } else {
            items.len()
        };
        let mut lines: Vec<String> = items[..shown].iter().map(|i| cut(i)).collect();
        if shown < items.len() {
            lines.push(format!("and {} more not shown", items.len() - shown));
        }
        Self {
            destination: cut(destination),
            operation: cut(operation),
            items: lines,
        }
    }
}

fn cut(text: &str) -> String {
    if text.len() <= MAX_PREVIEW_TEXT {
        return text.to_owned();
    }
    let mut end = MAX_PREVIEW_TEXT;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

/// One review as the approval center shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EffectReviewV1 {
    pub schema: String,
    pub review_id: String,
    pub kind: EffectReviewKindV1,
    pub effect_class: EffectClassId,
    pub tier: EffectTier,
    pub effect_key: Sha256Hex,
    pub effect_digest: Sha256Hex,
    pub preview: EffectPreviewV1,
    /// Always both choices, narrowest first.
    pub choices: Vec<EffectChoiceV1>,
    pub preselected: EffectChoiceV1,
    /// Held classes need proof of presence for either choice.
    pub presence_required: bool,
    /// A command approval saved before effect binding reaches this class;
    /// this is the one re-ask that moves it onto the effect key.
    pub migrated: bool,
}

impl EffectReviewV1 {
    pub fn new(
        review_id: String,
        kind: EffectReviewKindV1,
        effect: &EffectBindingV1,
        tier: EffectTier,
        preview: EffectPreviewV1,
        migrated: bool,
    ) -> Self {
        Self {
            schema: EFFECT_REVIEW_SCHEMA.to_owned(),
            review_id,
            kind,
            effect_class: effect.class.clone(),
            tier,
            effect_key: effect.key.clone(),
            effect_digest: effect.digest.clone(),
            preview,
            choices: EffectChoiceV1::ALL.to_vec(),
            preselected: EffectChoiceV1::AllowOnce,
            presence_required: tier >= EffectTier::HeldCrossing,
            migrated,
        }
    }

    /// The rules the approval invariant states for every review.
    pub fn check(&self) -> Result<(), &'static str> {
        if self.schema != EFFECT_REVIEW_SCHEMA {
            return Err("effect_review_schema");
        }
        if self.choices != EffectChoiceV1::ALL {
            return Err("effect_review_choices");
        }
        if self.preselected != EffectChoiceV1::AllowOnce {
            return Err("effect_review_preselected");
        }
        if self.tier.asks_nobody() {
            return Err("effect_review_tier");
        }
        if self.tier >= EffectTier::HeldCrossing && !self.presence_required {
            return Err("effect_review_presence");
        }
        Ok(())
    }
}

/// The identity a review and its answer bind.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EffectBindingV1 {
    pub class: EffectClassId,
    pub key: Sha256Hex,
    pub digest: Sha256Hex,
}

/// A saved answer. Allow once carries the digest it is spent by.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EffectDecisionV1 {
    pub choice: EffectChoiceV1,
    pub class: EffectClassId,
    pub key: Sha256Hex,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<Sha256Hex>,
}

impl EffectDecisionV1 {
    /// Whether this answer releases `effect`. The class and key must both
    /// match: a key saved for one class says nothing about another, even on
    /// the same target. Allow once must also name the exact digest.
    pub fn covers(&self, effect: &EffectBindingV1) -> bool {
        if self.class != effect.class || self.key != effect.key {
            return false;
        }
        match self.choice {
            EffectChoiceV1::AlwaysAllow => true,
            EffectChoiceV1::AllowOnce => self.digest.as_ref() == Some(&effect.digest),
        }
    }
}

#[cfg(test)]
#[path = "effect_review_tests.rs"]
mod tests;
