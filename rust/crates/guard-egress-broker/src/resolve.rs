//! Name resolution happens here, host-side (GSB-T068).
//!
//! A box has no route to a name server, so the broker is the only place a
//! name becomes an address. A public name that resolves to a local or
//! private address is refused: otherwise a name the box controls could point
//! the broker at the approval center or a service on the host's network.

use std::net::{SocketAddr, ToSocketAddrs};

use crate::host::{is_internal_address, Host};
use crate::policy::Refusal;

/// The most addresses the broker tries for one name.
pub const MAX_ADDRESSES: usize = 8;

pub trait Resolve: Send + Sync {
    fn resolve(&self, host: &Host, port: u16) -> Result<Vec<SocketAddr>, Refusal>;
}

/// The host's resolver, with internal answers refused.
pub struct SystemResolver;

impl Resolve for SystemResolver {
    fn resolve(&self, host: &Host, port: u16) -> Result<Vec<SocketAddr>, Refusal> {
        let Host::Name(name) = host else {
            return Err(Refusal::Unresolved);
        };
        let addresses: Vec<SocketAddr> = (name.as_str(), port)
            .to_socket_addrs()
            .map_err(|_| Refusal::Unresolved)?
            .take(MAX_ADDRESSES)
            .collect();
        public_only(addresses)
    }
}

/// Refuse the whole answer if any address in it is internal, so a mixed
/// answer cannot be used to rebind between connection attempts.
pub fn public_only(addresses: Vec<SocketAddr>) -> Result<Vec<SocketAddr>, Refusal> {
    if addresses.is_empty() {
        return Err(Refusal::Unresolved);
    }
    if addresses
        .iter()
        .any(|address| is_internal_address(&address.ip()))
    {
        return Err(Refusal::InternalAddress);
    }
    Ok(addresses)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mixed_answer_is_refused_whole() {
        let public: SocketAddr = "198.51.100.7:443".parse().unwrap();
        let loopback: SocketAddr = "127.0.0.1:443".parse().unwrap();
        assert_eq!(public_only(vec![public]), Ok(vec![public]));
        assert_eq!(
            public_only(vec![public, loopback]),
            Err(Refusal::InternalAddress)
        );
        assert_eq!(public_only(Vec::new()), Err(Refusal::Unresolved));
    }

    #[test]
    fn the_system_resolver_refuses_addresses_and_local_names() {
        let address = Host::Address("198.51.100.7".parse().unwrap());
        assert_eq!(
            SystemResolver.resolve(&address, 443),
            Err(Refusal::Unresolved)
        );
        let local = Host::Name("localhost".into());
        assert_eq!(
            SystemResolver.resolve(&local, 443),
            Err(Refusal::InternalAddress)
        );
    }
}
