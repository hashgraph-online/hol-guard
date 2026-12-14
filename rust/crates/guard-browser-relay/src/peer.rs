//! The peer-user check from ADR 0017: where the platform reports which user owns the other end of
//! a loopback connection, a connection from a different user is refused before a byte is read.
//!
//! Linux reports it in `/proc/net/tcp`. Other platforms report nothing this crate can read without
//! `unsafe` code, so there the capability alone keeps other users out.

use std::net::{SocketAddr, SocketAddrV4};

/// What the platform says about the peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerUser {
    /// The same user as this process.
    Same,
    /// Another user: refuse.
    Different,
    /// The platform reports owners but this connection could not be found: refuse.
    Unknown,
    /// The platform does not report owners.
    NotReported,
}

impl PeerUser {
    pub fn allowed(self) -> bool {
        matches!(self, Self::Same | Self::NotReported)
    }
}

/// Checks the owner of the connection from `peer` to `local`.
pub fn check(peer: SocketAddr, local: SocketAddr) -> PeerUser {
    if !cfg!(target_os = "linux") {
        return PeerUser::NotReported;
    }
    let (SocketAddr::V4(peer), SocketAddr::V4(local)) = (peer, local) else {
        return PeerUser::Unknown;
    };
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return PeerUser::Unknown;
    };
    let Ok(table) = std::fs::read_to_string("/proc/net/tcp") else {
        return PeerUser::Unknown;
    };
    match (own_uid(&status), socket_owner(&table, peer, local)) {
        (Some(own), Some(owner)) if own == owner => PeerUser::Same,
        (Some(_), Some(_)) => PeerUser::Different,
        _ => PeerUser::Unknown,
    }
}

/// The real user id from `/proc/self/status`.
pub(crate) fn own_uid(status: &str) -> Option<u32> {
    let line = status.lines().find(|line| line.starts_with("Uid:"))?;
    line["Uid:".len()..].split_whitespace().next()?.parse().ok()
}

/// The owner of the socket whose local end is `peer` and remote end is `local`, from the text of
/// `/proc/net/tcp`.
pub(crate) fn socket_owner(table: &str, peer: SocketAddrV4, local: SocketAddrV4) -> Option<u32> {
    let want_local = proc_address(peer);
    let want_remote = proc_address(local);
    table.lines().skip(1).find_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let (Some(local), Some(remote), Some(uid)) = (fields.get(1), fields.get(2), fields.get(7))
        else {
            return None;
        };
        if local.eq_ignore_ascii_case(&want_local) && remote.eq_ignore_ascii_case(&want_remote) {
            uid.parse().ok()
        } else {
            None
        }
    })
}

/// The kernel's text for an IPv4 address and port: the address as a host-order 32-bit hex number
/// (little-endian on every platform Guard ships), then the port in hex.
fn proc_address(address: SocketAddrV4) -> String {
    let octets = address.ip().octets();
    let value = u32::from_le_bytes(octets);
    format!("{value:08X}:{:04X}", address.port())
}
