//! Schedule the next publication from the acknowledged snapshot's lifetime.

use sha2::{Digest, Sha256};

pub(super) fn due_ms(expires: u64, now: u64, generation: u64, digest: &str) -> u64 {
    let remaining = expires.saturating_sub(now) as f64;
    let lead = (remaining * 0.1).clamp(1_000.0, 300_000.0);
    let seed = Sha256::digest(format!("{generation}:{digest}").as_bytes());
    let fraction = f64::from(u32::from_be_bytes([seed[0], seed[1], seed[2], seed[3]]))
        / (f64::from(u32::MAX) + 1.0);
    let jitter = (remaining * 0.05).min(30_000.0) * fraction;
    now.min(expires)
        .saturating_add((remaining - lead - jitter).max(0.0) as u64)
}
