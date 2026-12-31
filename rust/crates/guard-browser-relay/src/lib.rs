//! The browser DevTools protocol relay (ADR 0017, BP-T082).
//!
//! This crate owns the transport side of the relay: WebSocket framing, the opening handshake,
//! the listener capability, discovery endpoint rewriting and target tracking. It makes no
//! decision. Each command is reduced to [`command::CommandFacts`] and handed to a
//! [`command::RelayDecider`], which the runtime implements with the same browser action model as
//! the tool-call layer. [`serve::Relay`] is the loopback listener that drives these pieces
//! (BP-T083); it uses only `std::net` and threads, with no async runtime.
#![forbid(unsafe_code)]

mod asker;
pub mod capability;
pub mod command;
pub mod discovery;
mod download_mark;
pub mod downloads;
pub mod file_kind;
pub mod fills;
pub mod frame;
pub mod handshake;
mod hang_up;
mod http;
pub mod message;
pub mod page_gate;
pub mod peer;
pub mod pipe;
mod pipe_message;
mod pipe_socket;
mod pipe_writer;
mod plain_file;
mod plain_office;
mod plain_pdf;
mod plain_picture;
pub use plain_picture::is_whole as is_whole_picture;
mod pump;
mod scrub;
mod scrub_escape;
pub mod serve;
pub mod sign_in;
pub mod stop;
pub mod targets;
pub mod turn;
mod turn_fields;
mod turn_replay;
pub mod upstream;
mod wire;

/// Caps from ADR 0017. Each one fails closed.
pub mod caps {
    /// Largest message after reassembly. Sized for a full-page screenshot.
    pub const MESSAGE_BYTES: usize = 64 * 1024 * 1024;
    /// Buffered bytes per connection, both directions together.
    pub const CONNECTION_BUFFER_BYTES: usize = 128 * 1024 * 1024;
    /// Commands forwarded and still awaiting the browser's reply, per connection.
    pub const COMMANDS_AWAITING_REPLY: usize = 256;
    /// Commands awaiting a decision, per connection. The listener decides one command at a time
    /// and reads nothing more from the driver meanwhile, so it stays far below this cap.
    pub const COMMANDS_AWAITING_DECISION: usize = 32;
    /// Targets tracked per connection.
    pub const TRACKED_TARGETS: usize = 512;
    /// Frames tracked per target.
    pub const TRACKED_FRAMES_PER_TARGET: usize = 256;
    /// Script hashes kept per target's main document (PRD 6.3 `page.script_hashes`). Past this
    /// the inventory is dropped whole.
    pub const SCRIPT_HASHES_PER_TARGET: usize = 256;
    /// Largest HTTP request or response head the handshake reads.
    pub const HANDSHAKE_HEAD_BYTES: usize = 8 * 1024;
    /// Completed downloads being decided at once, per connection. Past this a download is
    /// refused.
    pub const DOWNLOADS_AWAITING_DECISION: usize = 8;
}

#[cfg(test)]
mod asker_tests;
#[cfg(test)]
mod capability_tests;
#[cfg(test)]
mod command_tests;
#[cfg(test)]
mod discovery_tests;
#[cfg(test)]
mod downloads_tests;
#[cfg(test)]
mod file_kind_tests;
#[cfg(test)]
mod fills_serve_tests;
#[cfg(test)]
mod fills_tests;
#[cfg(test)]
mod frame_tests;
#[cfg(test)]
mod handshake_tests;
#[cfg(test)]
mod http_tests;
#[cfg(test)]
mod message_tests;
#[cfg(test)]
mod page_gate_tests;
#[cfg(test)]
mod peer_tests;
#[cfg(test)]
mod pipe_tests;
#[cfg(test)]
mod plain_file_tests;
#[cfg(test)]
mod plain_picture_tests;
#[cfg(test)]
mod scripts_tests;
#[cfg(test)]
mod scrub_tests;
#[cfg(test)]
mod serve_started_tests;
#[cfg(test)]
mod serve_tests;
#[cfg(test)]
mod sign_in_tests;
#[cfg(test)]
mod soak_tests;
#[cfg(test)]
mod stop_tests;
#[cfg(test)]
mod targets_shown_tests;
#[cfg(test)]
mod targets_tests;
#[cfg(test)]
mod turn_change_tests;
#[cfg(test)]
mod turn_replay_tests;
#[cfg(test)]
mod turn_tests;
#[cfg(test)]
mod upstream_tests;
