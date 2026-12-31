//! Two connected sockets inside this process.

use std::io;
use std::net::{Ipv4Addr, TcpListener, TcpStream};

/// How many other callers may reach the address first before the pair is given up.
const STRANGERS: usize = 64;

/// Connects two sockets to each other. The address takes connections only while this runs, and
/// only the one made here is kept: any other caller is dropped unread, so no program outside this
/// process ever holds an end.
pub(crate) fn private_pair() -> io::Result<(TcpStream, TcpStream)> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let theirs = TcpStream::connect(listener.local_addr()?)?;
    let own = theirs.local_addr()?;
    for _ in 0..STRANGERS {
        let (ours, caller) = listener.accept()?;
        if caller == own {
            ours.set_nodelay(true)?;
            theirs.set_nodelay(true)?;
            return Ok((ours, theirs));
        }
    }
    Err(io::Error::other("the private connection was not made"))
}
