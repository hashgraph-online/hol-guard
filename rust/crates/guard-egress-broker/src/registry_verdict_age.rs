//! The age half of the package verdict: what the registry's own package
//! document adds to a decision (GSR-T052), kept apart from the cache and
//! the hold list in the parent module. It can only tighten a decision.

use time::OffsetDateTime;

use super::{Aged, Artifact, Decision, HoldReason, Integrity, Packages, Verdict};

impl Packages {
    pub(super) fn old_enough(&self, at: i64, now: OffsetDateTime) -> bool {
        OffsetDateTime::from_unix_timestamp(at)
            .ok()
            .and_then(|at| at.checked_add(self.min_age))
            .is_some_and(|old_enough| old_enough <= now)
    }

    /// An artifact no pin and no verdict covers, read against the age its
    /// public registry's own document gave it. The document can only tighten:
    /// a release it dates too recently is held as young, and bytes other than
    /// it lists are held as different. A release it dates as old enough is
    /// still held as unknown, because age alone is not a clean verdict, so
    /// nothing passes here that an empty cache would have held.
    pub(super) fn decide_aged(
        &self,
        host: &str,
        artifact: &Artifact,
        integrity: Option<&Integrity>,
        now: OffsetDateTime,
    ) -> Decision {
        let Some(aged) = self.ages.get(host, artifact) else {
            return Decision::Held(HoldReason::Unknown);
        };
        if let (Some(served), Some(listed)) = (integrity, aged.integrity.as_deref()) {
            if !served.matches(listed) {
                return Decision::Held(HoldReason::Different);
            }
        }
        if !self.old_enough(aged.published, now) {
            Decision::Held(HoldReason::Young)
        } else if !self.old_enough(aged.created, now) {
            Decision::Held(HoldReason::YoungPackage)
        } else {
            Decision::Held(HoldReason::Unknown)
        }
    }

    /// Trust the package documents `host` serves, in addition to the public
    /// npm registry's.
    pub fn trust_metadata(&mut self, host: &str) {
        self.ages.trust(host);
    }

    /// Reserve the read of the registry's package document for `artifact`:
    /// `true` for the one download that should make it.
    pub fn wants_age(&self, host: &str, artifact: &Artifact) -> bool {
        self.ages.claim(host, artifact)
    }

    /// Wait, for a bounded time, for another download's read of the package
    /// document for `artifact` to finish.
    pub fn await_age(&self, artifact: &Artifact) {
        self.ages.wait(artifact);
    }

    /// Remember what the registry's package document said, or that it said
    /// nothing, so it is asked once per artifact.
    pub fn learn_age(&self, artifact: Artifact, aged: Option<Aged>) {
        self.ages.learn(artifact, aged);
    }

    /// When the version a clean verdict covers was published, in Unix
    /// seconds, if the cache knows.
    ///
    /// A registry's own date counts only from a host whose documents are
    /// trusted and only when the document lists the bytes served, so a mirror
    /// never shows a date cached from the public registry and a mismatched
    /// document supplies none.
    pub fn published(&self, host: &str, artifact: &Artifact, served: &Integrity) -> Option<i64> {
        match self.verdicts.get(artifact) {
            Some(Verdict::Clean { published, .. }) => *published,
            Some(Verdict::Bad { .. }) => None,
            None => {
                let aged = self.ages.get(host, artifact)?;
                served
                    .matches(aged.integrity.as_deref()?)
                    .then_some(aged.published)
            }
        }
    }
}
