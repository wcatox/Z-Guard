//! Platform-neutral routing helpers.

use std::net::Ipv4Addr;

use ipnet::Ipv4Net;

/// Receives `/32` routes discovered by the DNS proxy.
///
/// Windows implements this with `CreateIpForwardEntry2`, Android/Linux with
/// `ip route`, and tests with a recording sink.
pub trait RouteSink: Send + Sync {
    fn add_route(&self, ip: Ipv4Addr, prefix_len: u8, label: &str);
}

/// A sink that ignores every route. Useful in tests and on platforms that do
/// not need route injection.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopRouteSink;

impl RouteSink for NoopRouteSink {
    fn add_route(&self, _ip: Ipv4Addr, _prefix_len: u8, _label: &str) {}
}

/// Mirror of `isUnsafeIP` from the Go engine: never add routes for the VPS,
/// private ranges, loopback, link-local or multicast.
pub fn is_unsafe_ip(vps: Ipv4Addr, ip: Ipv4Addr) -> bool {
    if ip == vps {
        return true;
    }
    let [a, b, _, _] = ip.octets();
    if a == 0 || a == 10 || a == 127 || a >= 224 {
        return true;
    }
    if a == 192 && b == 168 {
        return true;
    }
    if a == 172 && (16..=31).contains(&b) {
        return true;
    }
    if a == 169 && b == 254 {
        return true;
    }
    if a == 100 && (64..=127).contains(&b) {
        return true;
    }
    if a == 198 && (b == 18 || b == 19) {
        return true;
    }
    false
}

/// Parse `10.0.0.0/8` or a bare IP (implicit `/32`) into an IPv4 network.
pub fn parse_cidr(value: &str) -> Option<Ipv4Net> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    if value.contains('/') {
        value.parse().ok()
    } else {
        format!("{value}/32").parse().ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VPS: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);

    #[test]
    fn vps_and_private_ranges_are_unsafe() {
        for ip in [
            VPS,
            Ipv4Addr::new(0, 0, 0, 0),
            Ipv4Addr::new(10, 1, 2, 3),
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(192, 168, 1, 1),
            Ipv4Addr::new(172, 16, 0, 1),
            Ipv4Addr::new(172, 31, 255, 254),
            Ipv4Addr::new(169, 254, 1, 1),
            Ipv4Addr::new(100, 64, 0, 1),
            Ipv4Addr::new(100, 127, 255, 254),
            Ipv4Addr::new(198, 18, 0, 1),
            Ipv4Addr::new(198, 19, 1, 1),
            Ipv4Addr::new(224, 0, 0, 1),
            Ipv4Addr::new(255, 255, 255, 255),
        ] {
            assert!(is_unsafe_ip(VPS, ip), "{ip} must be unsafe");
        }
    }

    #[test]
    fn public_addresses_are_safe() {
        for ip in [
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(8, 8, 8, 8),
            Ipv4Addr::new(172, 32, 0, 1),
            Ipv4Addr::new(192, 169, 1, 1),
        ] {
            assert!(!is_unsafe_ip(VPS, ip), "{ip} must be safe");
        }
    }

    #[test]
    fn parses_cidrs_and_bare_ips() {
        assert_eq!(
            parse_cidr("10.0.0.0/8").unwrap(),
            "10.0.0.0/8".parse::<Ipv4Net>().unwrap()
        );
        assert_eq!(
            parse_cidr("1.2.3.4").unwrap(),
            "1.2.3.4/32".parse::<Ipv4Net>().unwrap()
        );
        assert_eq!(parse_cidr(""), None);
        assert_eq!(parse_cidr("not-an-ip"), None);
    }
}
