use std::net::{Ipv4Addr, SocketAddrV4};

use crate::peer::{own_uid, socket_owner, PeerUser};

// Synthetic `/proc/net/tcp` rows: the listener on port 4100 (0x1004), a driver connection from
// port 51000 (0xC738) owned by user 1000, and one from port 51001 (0xC739) owned by user 1001.
const TABLE: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1004 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 11 1 0 100 0 0 10 0
   1: 0100007F:C738 0100007F:1004 01 00000000:00000000 00:00000000 00000000  1000        0 12 1 0 20 4 30 10 -1
   2: 0100007F:C739 0100007F:1004 01 00000000:00000000 00:00000000 00000000  1001        0 13 1 0 20 4 30 10 -1
";

fn loopback(port: u16) -> SocketAddrV4 {
    SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)
}

#[test]
fn the_connection_owner_is_read_from_the_peer_row() {
    assert_eq!(
        socket_owner(TABLE, loopback(51000), loopback(4100)),
        Some(1000)
    );
    assert_eq!(
        socket_owner(TABLE, loopback(51001), loopback(4100)),
        Some(1001)
    );
    assert_eq!(socket_owner(TABLE, loopback(51002), loopback(4100)), None);
    assert_eq!(
        socket_owner(TABLE, loopback(4100), loopback(51000)),
        None,
        "the listener's own row is not the peer"
    );
}

#[test]
fn the_process_user_is_the_real_uid() {
    assert_eq!(
        own_uid("Name:\tguard\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\n"),
        Some(1000)
    );
    assert_eq!(own_uid("Name:\tguard\n"), None);
}

#[test]
fn only_the_same_user_or_an_unreporting_platform_is_allowed() {
    assert!(PeerUser::Same.allowed());
    assert!(PeerUser::NotReported.allowed());
    assert!(!PeerUser::Different.allowed());
    assert!(!PeerUser::Unknown.allowed());
}
