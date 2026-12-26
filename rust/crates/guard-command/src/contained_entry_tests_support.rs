//! Gates for tests that choose their harnesses.

use crate::contained_entry::{Gate, HARNESSES};

/// A gate with `on` turned on and every other harness declined, so no
/// platform default applies.
pub(crate) fn only(on: &[&str]) -> Gate {
    let named = |names: &[&str]| names.iter().map(|name| (*name).to_owned()).collect();
    let off: Vec<&str> = HARNESSES
        .into_iter()
        .filter(|harness| !on.contains(harness))
        .collect();
    Gate::with_declined(named(on), named(&off)).expect("routed harnesses")
}
