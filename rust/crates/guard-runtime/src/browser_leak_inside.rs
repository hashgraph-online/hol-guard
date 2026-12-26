//! Whether a page with a public-looking name is answered inside a private network.
//!
//! A company's own site may have an ordinary name that only its network resolves. Nobody signs in to
//! it, and still its text is not public. The name was just looked up for the page itself, so asking
//! again costs next to nothing.

use std::net::IpAddr;
use std::sync::mpsc;
use std::time::Duration;

use guard_egress_broker::host::is_internal_address;

/// How long the lookup may take. A page whose name gives no answer in time is not called public.
const LOOKUP_TIMEOUT: Duration = Duration::from_millis(250);

/// Whether `page` is on this computer or inside a private network, as far as its name tells.
pub(crate) fn answers_inside(page: &str) -> bool {
    let Some(host) = host_of(page) else {
        return false;
    };
    if let Ok(address) = host.parse() {
        return is_inside(&[address]);
    }
    let (sender, found) = mpsc::channel();
    let asked = std::thread::Builder::new()
        .name("browser-leak-lookup".to_owned())
        .spawn(move || {
            let _ = sender.send(look_up(&host));
        });
    asked.is_err()
        || found
            .recv_timeout(LOOKUP_TIMEOUT)
            .map_or(true, |addresses| is_inside(&addresses))
}

/// Whether this computer serves `page`. A page the person builds here is like a file of the project;
/// a page of the company's network is not.
pub(crate) fn on_this_computer(page: &str) -> bool {
    crate::browser_debug_ports::loopback_port(page).is_some()
}

/// The addresses of `host`. A name nobody here can look up is one a proxy opened, so it has none.
#[cfg(not(test))]
fn look_up(host: &str) -> Vec<IpAddr> {
    use std::net::ToSocketAddrs;
    (host, 443)
        .to_socket_addrs()
        .map(|all| all.map(|one| one.ip()).collect())
        .unwrap_or_default()
}

/// Tests ask no name server. One made-up company site answers inside.
#[cfg(test)]
fn look_up(host: &str) -> Vec<IpAddr> {
    let inside = host == "wiki.example-company.com";
    inside
        .then(|| IpAddr::from([10, 1, 2, 3]))
        .into_iter()
        .collect()
}

fn host_of(page: &str) -> Option<String> {
    let page = url::Url::parse(page.trim()).ok()?;
    if !matches!(page.scheme(), "http" | "https") {
        return None;
    }
    let host = page.host_str()?;
    Some(host.trim_matches(['[', ']']).to_owned())
}

/// Some proxies answer every name with an address from the benchmarking range. That says nothing
/// about the page.
fn is_inside(addresses: &[IpAddr]) -> bool {
    addresses.iter().any(|address| {
        let stand_in =
            matches!(address, IpAddr::V4(v4) if matches!(v4.octets(), [198, 18 | 19, ..]));
        !stand_in && is_internal_address(address)
    })
}

#[cfg(test)]
#[path = "browser_leak_inside_tests.rs"]
mod tests;
