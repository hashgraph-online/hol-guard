//! Effect policy evaluation (GSB-T160, GSB-T161).
//!
//! A policy is data (`effect-policy.v1`): rules that select effect classes,
//! and optionally target digests, and choose `silent`, `notify`, `held` or
//! `denied`. No rule names a harness tool or a command, so one compiled set
//! gives the same answer on every harness.
//!
//! [`EffectPolicySet::compile`] is where the relaxable table holds. A rule
//! may always tighten. Giving a class an outcome below its built-in default
//! needs a class the built-in table marks relaxable, and never applies to a
//! denied tier or to `unknown`. A rule that names such a class exactly does
//! not compile at all. A prefix such as `git.push.*` relaxes only the
//! relaxable classes under it and leaves the others at their default, so a
//! prefix never widens a class the table fixes. A selector that names no
//! class does not compile either, so a misspelled class can not quietly
//! select nothing.
//!
//! [`EffectPolicySet::outcome`] then reads every rule that matches:
//!
//! - a rule at or above the default wins over any that relaxes, and the
//!   strictest such rule decides. An organization can pin a class to its
//!   default by naming that default;
//! - otherwise the most relaxed permitted rule decides;
//! - otherwise the tier's default stands.
//!
//! A relaxation is checked again against the tier the caller passes: a class
//! the broker already raised to denied, such as a held effect on a
//! destination nobody pinned, is never relaxed.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use crate::{
    policy_outcome_permitted, EffectClassV1, EffectPolicyOutcome, EffectPolicyV1, EffectRegistry,
    EffectTier,
};

const STRICT: &str = include_str!("../../../../contracts/effects/presets/strict.v1.json");

static STRICT_PRESET: LazyLock<EffectPolicyV1> =
    LazyLock::new(|| serde_json::from_str(STRICT).expect("the strict effect policy preset parses"));

/// The strict profile's preset (GSB-T162): reads from hosts nobody pinned
/// are denied, and code-host and reversible cloud writes are held, so a
/// public-visibility write waits for a person. It only tightens.
pub fn strict_preset() -> &'static EffectPolicyV1 {
    &STRICT_PRESET
}

/// Why a policy document did not compile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EffectPolicyError {
    /// The document is outside the schema's bounds.
    Bounds(&'static str),
    /// A selector names no class in the registry.
    UnknownSelector { rule: String, selector: String },
    /// A rule relaxes a class the built-in table does not let it relax.
    Relaxes { rule: String, class: String },
}

impl EffectPolicyError {
    /// A stable code for logs and the CLI. It names no rule or class.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Bounds(code) => code,
            Self::UnknownSelector { .. } => "effect_policy_unknown_selector",
            Self::Relaxes { .. } => "effect_policy_relaxes_fixed_class",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Rule {
    selectors: Vec<String>,
    targets: Option<BTreeSet<String>>,
    outcome: EffectPolicyOutcome,
}

impl Rule {
    fn matches(&self, class: &str, target: Option<&str>) -> bool {
        let target_matches = match (&self.targets, target) {
            (None, _) => true,
            (Some(targets), Some(target)) => targets.contains(target),
            (Some(_), None) => false,
        };
        target_matches && self.selectors.iter().any(|s| selects(s, class))
    }
}

/// Whether `selector` selects `class`: the same id, or a dotted prefix
/// ending in `.*` that `class` extends by at least one segment.
pub fn selects(selector: &str, class: &str) -> bool {
    match selector.strip_suffix(".*") {
        Some(prefix) => class
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('.') && rest.len() > 1),
        None => selector == class,
    }
}

/// The compiled rules of every policy that applies, in no particular order:
/// the answer does not depend on which document a rule came from.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EffectPolicySet {
    rules: Vec<Rule>,
    unattended: bool,
}

impl EffectPolicySet {
    /// Compile `policies` against `registry`.
    pub fn compile(
        registry: &EffectRegistry,
        policies: &[EffectPolicyV1],
    ) -> Result<Self, EffectPolicyError> {
        let mut rules = Vec::new();
        for policy in policies {
            policy.check().map_err(EffectPolicyError::Bounds)?;
            for rule in &policy.rules {
                for selector in &rule.classes {
                    let selected: Vec<&EffectClassV1> = registry
                        .classes()
                        .filter(|class| selects(selector, class.id.as_str()))
                        .collect();
                    if selected.is_empty() {
                        return Err(EffectPolicyError::UnknownSelector {
                            rule: rule.id.clone(),
                            selector: selector.clone(),
                        });
                    }
                    let exact = !selector.ends_with(".*");
                    if let Some(class) = selected
                        .iter()
                        .find(|class| exact && !policy_outcome_permitted(class, rule.outcome))
                    {
                        return Err(EffectPolicyError::Relaxes {
                            rule: rule.id.clone(),
                            class: class.id.as_str().to_owned(),
                        });
                    }
                }
                rules.push(Rule {
                    selectors: rule.classes.clone(),
                    targets: rule
                        .target_digests
                        .as_ref()
                        .map(|t| t.iter().map(|d| d.as_str().to_owned()).collect()),
                    outcome: rule.outcome,
                });
            }
        }
        Ok(Self {
            rules,
            unattended: false,
        })
    }

    /// The same rules on a host where no person answers reviews (GSB-T125).
    /// There a held class is released only by a mission grant issued ahead
    /// of time or by a signed organization rule, and no rule compiled here
    /// is signed, so none of them relaxes a class whose default is held.
    /// Rules that tighten, and rules that relax a class that already
    /// passes, apply as before.
    pub fn unattended(mut self) -> Self {
        self.unattended = true;
        self
    }

    /// Whether no rule applies anywhere.
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// The outcome for an effect of `class` at `tier`, with `target` as its
    /// target digest when the caller has one. A rule that names target
    /// digests never matches an effect without one.
    pub fn outcome(
        &self,
        registry: &EffectRegistry,
        class: &str,
        tier: EffectTier,
        target: Option<&str>,
    ) -> EffectPolicyOutcome {
        let default = EffectPolicyOutcome::default_for(tier);
        let relaxable = tier != EffectTier::Denied
            && registry
                .get(class)
                .is_some_and(|entry| entry.relaxable && !entry.id.is_unknown());
        let mut tightest: Option<EffectPolicyOutcome> = None;
        let mut loosest: Option<EffectPolicyOutcome> = None;
        for rule in self.rules.iter().filter(|rule| rule.matches(class, target)) {
            if rule.outcome >= default {
                tightest = tightest.max(Some(rule.outcome));
            } else if relaxable && !(self.unattended && default >= EffectPolicyOutcome::Held) {
                loosest = Some(loosest.map_or(rule.outcome, |l| l.min(rule.outcome)));
            }
        }
        tightest.or(loosest).unwrap_or(default)
    }

    /// The tier an effect lands in once the policy has spoken: silent and
    /// notify pass, held is held, denied is denied. A contained effect that
    /// passes stays contained.
    pub fn tier(
        &self,
        registry: &EffectRegistry,
        class: &str,
        tier: EffectTier,
        target: Option<&str>,
    ) -> EffectTier {
        match self.outcome(registry, class, tier, target) {
            EffectPolicyOutcome::Silent | EffectPolicyOutcome::Notify => {
                if tier == EffectTier::Contained {
                    EffectTier::Contained
                } else {
                    EffectTier::RoutineCrossing
                }
            }
            EffectPolicyOutcome::Held => EffectTier::HeldCrossing,
            EffectPolicyOutcome::Denied => EffectTier::Denied,
        }
    }
}

#[cfg(test)]
#[path = "effect_policy_tests.rs"]
mod tests;
