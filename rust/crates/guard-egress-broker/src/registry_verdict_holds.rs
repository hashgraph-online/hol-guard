//! The session's hold list: which artifacts were held, with which bytes, and
//! the one review each may raise. Kept apart from the cache in the parent
//! module.

use super::{Artifact, Hold, Packages, MAX_HOLDS};

impl Packages {
    /// Record a hold. `false` when this artifact was already held in the
    /// session, whatever bytes were served the second time, so the person
    /// is asked once per artifact. The fetch is refused either way.
    pub fn hold(&self, hold: &Hold) -> bool {
        let Ok(mut holds) = self.holds.lock() else {
            return false;
        };
        if holds.contains_key(&hold.artifact) || holds.len() >= MAX_HOLDS {
            return false;
        }
        holds.insert(hold.artifact.clone(), hold.integrity.clone());
        true
    }

    /// Reserve a review for these bytes: `true` when the artifact is already
    /// held with them, or the session had room and now holds them. Other
    /// bytes for a held artifact, or a full hold list, raise no new review,
    /// so a session cannot raise reviews without end. The check and the
    /// hold are one step, so two downloads at once cannot both take the
    /// last slot or both claim one artifact with different bytes.
    pub fn reserve_review(&self, artifact: &Artifact, integrity: &str) -> bool {
        let Ok(mut holds) = self.holds.lock() else {
            return false;
        };
        match holds.get(artifact) {
            Some(held) => held == integrity,
            None if holds.len() < MAX_HOLDS => {
                holds.insert(artifact.clone(), integrity.to_owned());
                true
            }
            None => false,
        }
    }

    /// The holds recorded so far, for the resident to raise as reviews.
    pub fn holds(&self) -> Vec<(Artifact, String)> {
        self.holds
            .lock()
            .map(|holds| {
                holds
                    .iter()
                    .map(|(artifact, integrity)| (artifact.clone(), integrity.clone()))
                    .collect()
            })
            .unwrap_or_default()
    }
}
