//! A committed file of a Git checkout a tool keeps below a hidden home
//! directory.
//!
//! Tools clone repositories into their own dot-directories: a test harness or
//! hook runner caches a checkout under `~/.cache`, a plugin manager clones
//! into `~/.local/share`, and a shell framework or version manager is itself
//! the checkout (`~/.oh-my-zsh`, `~/.nvm`). The hidden-content screen reads
//! such a path by its names alone, so it refuses a whole download cache and
//! any file in a tool's top slot, and a `jq` over a catalog the checkout
//! commits collected an approval nobody answered. The checkout's own index is
//! the better witness: a file Git tracks is the repository's content, not a
//! token a tool wrote beside it.
//!
//! What keeps its review:
//! - a checkout at or above the home directory, which is a dotfiles
//!   repository, and one inside a harness directory, whose skills and plugins
//!   have rules of their own;
//! - anything inside a credential store at any depth, or inside a store
//!   directory the tracked-file proof refuses (`.config`, `.npm`, `.ssh`);
//! - a hidden name anywhere below the checkout, its `.git` tree included, and
//!   whatever a `.git` pointer names as the administrative directory;
//! - a file the index does not list, or a file under a build-output directory;
//! - a name the sensitive-path or credential-name screens flag;
//! - a file with a second hard link, which could alias a key file;
//! - any file the secret detector, reading the whole file, does not find
//!   clean, since a dotfiles repository kept below a hidden folder tracks
//!   shell profiles and histories that export tokens;
//! - a file past 512 KiB, which is not scanned;
//! - a name a secret is conventionally written under (`config.json`,
//!   `settings.toml`) unless the file is small and the secret detector finds
//!   it clean.

use std::path::{Component, Path};

use crate::credential_store_names::{
    names_hold_credential_store, secret_bearing_file_name, HARNESS_DIRECTORIES,
};
use crate::pretool::search_scope_tracked::{Tracked, TrackedFiles, MAX_FILE_BYTES};

/// The largest committed file a read is scanned whole for. A tool's
/// catalog fits below it; a larger file keeps its review. The scan runs
/// inside the hook's time budget, so the cap bounds its cost as well.
const MAX_CHECKOUT_FILE_BYTES: u64 = 512 * 1024;

/// Whether `canonical`, a resolved file whose lowercased names below the home
/// directory are `lowered`, is a committed file of a checkout kept below a
/// hidden home directory.
pub(super) fn committed_file(canonical: &Path, lowered: &[String], home_dir: Option<&str>) -> bool {
    let Some((leaf, parents)) = lowered.split_last() else {
        return false;
    };
    let Some(first) = parents.first() else {
        return false;
    };
    if !first.starts_with('.')
        || HARNESS_DIRECTORIES.contains(&first.as_str())
        || names_hold_credential_store(lowered)
    {
        return false;
    }
    let Some(home) = home_dir.and_then(|value| std::fs::canonicalize(value).ok()) else {
        return false;
    };
    let Some(repository) = canonical
        .parent()
        .and_then(|directory| super::super::work_tree_from(directory, home_dir))
    else {
        return false;
    };
    // The search for the work tree may climb a temporary root; the checkout
    // this rule reads has to sit strictly inside the home directory.
    if !repository.starts_with(&home) || repository == home.as_path() {
        return false;
    }
    if super::super::administrative_tree_holds(repository, canonical) {
        return false;
    }
    let Ok(inside) = canonical.strip_prefix(repository) else {
        return false;
    };
    let plain = inside.components().all(|component| match component {
        Component::Normal(name) => !name.to_string_lossy().starts_with('.'),
        _ => false,
    });
    // Tracked build artifacts are not covered by the checkout exception.
    // Inspect only directories below the checkout root, not its own name
    // or the file's basename.
    let build_output = inside.parent().is_some_and(|parent| {
        parent.components().any(|component| match component {
            Component::Normal(name) => {
                let name = name.to_string_lossy();
                ["dist", "build", "out"]
                    .iter()
                    .any(|directory| name.eq_ignore_ascii_case(directory))
            }
            _ => false,
        })
    });
    if !plain
        || build_output
        || guard_secure_fs::sensitive_path_family(canonical).is_some()
        || guard_secure_fs::credential_named_path(canonical)
    {
        return false;
    }
    // A second hard link gives the same bytes another name, so a tracked
    // path could alias a key file outside the checkout.
    let Ok(metadata) = std::fs::symlink_metadata(canonical) else {
        return false;
    };
    if !metadata.is_file() || !crate::node_build_output::single_link_file(canonical, &metadata) {
        return false;
    }
    // The index says the file belongs to the checkout, not that it holds no
    // secret: a dotfiles repository kept below a hidden folder
    // (`~/.dotfiles`, a chezmoi source directory) tracks shell profiles and
    // shell histories that export tokens, under names no other screen
    // flags. So the whole file must come back clean from the secret
    // detector. A large catalog is read whole up to a cap; a file past it,
    // or a name a secret is conventionally written under past the small
    // budget, keeps its review.
    let limit = if secret_bearing_file_name(leaf) {
        MAX_FILE_BYTES
    } else {
        MAX_CHECKOUT_FILE_BYTES
    };
    TrackedFiles::default().classify_within(canonical, limit) == Tracked::Clean
}
