//! Lists a folder together with what a file system already knows about each
//! entry: its kind, its identity and how many names it has.
//!
//! macOS answers these for a batch of entries in one call. Asking for them one
//! file at a time takes several times as long, which decides whether a search
//! of a large project finishes in time. Other systems have no such call, so
//! the crate is empty there and callers list folders the ordinary way.
//!
//! This crate only reads folders. What an answer means is for its caller.

#[cfg(target_os = "macos")]
mod macos;
#[cfg(all(test, target_os = "macos"))]
mod macos_tests;

#[cfg(target_os = "macos")]
pub use macos::{Entry, Folder, Identity, Kind, Reader};
