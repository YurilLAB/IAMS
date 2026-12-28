//! IP networks, for proxies and for the servers of applications.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

/// An IP network in CIDR notation, e.g. `10.0.0.0/8` or `fd00::/8`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

impl FromStr for Cidr {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (addr, prefix) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let addr: IpAddr = addr
            .trim()
            .parse()
            .map_err(|_| format!("invalid IP address in {s:?}"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            Some(p) => p
                .trim()
                .parse::<u8>()
                .ok()
                .filter(|p| *p <= max)
                .ok_or_else(|| format!("invalid prefix length in {s:?}"))?,
            None => max,
        };
        Ok(Self { addr, prefix })
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

impl Cidr {
    /// Whether this is most of the internet. The largest networks that belong to
    /// somebody are `10.0.0.0/8` and `fc00::/7`.
    pub fn is_everybody(&self) -> bool {
        self.prefix < if self.addr.is_ipv4() { 8 } else { 7 }
    }

    /// Whether `ip` is inside this network.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, canonical(ip)) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                u32::from(net) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                u128::from(net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }

    /// The address that the network begins with.
    fn first(&self) -> IpAddr {
        match self.addr {
            IpAddr::V4(net) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                IpAddr::V4((u32::from(net) & mask).into())
            }
            IpAddr::V6(net) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                IpAddr::V6((u128::from(net) & mask).into())
            }
        }
    }

    /// As it should be written, if somebody can own that: `10.1.2.3/8` is likely
    /// to be a mistake for something much smaller.
    pub fn of_somebody(s: &str) -> Result<Self, String> {
        let network: Self = s.parse()?;
        if network.is_everybody() {
            return Err(format!("{s:?} covers most of the internet"));
        }
        if network.first() != network.addr {
            let should = Self {
                addr: network.first(),
                ..network
            };
            return Err(format!(
                "{s:?} is an address and a network at once; write {} or {should}",
                network.addr
            ));
        }
        if canonical(network.addr) != network.addr {
            return Err(format!("write {s:?} as an IPv4 network"));
        }
        Ok(network)
    }
}

/// Whether that is an address in one of these networks. Something that isn't an address
/// is in none.
pub fn is_in(networks: &[String], address: Option<&str>) -> bool {
    let ip = address.and_then(|a| a.parse::<IpAddr>().ok());
    let is_there =
        |n: &String| ip.is_some_and(|ip| n.parse::<Cidr>().is_ok_and(|n| n.contains(ip)));
    networks.iter().any(is_there)
}

/// Unwrap IPv4-mapped IPv6 addresses (`::ffff:1.2.3.4`).
pub fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn cidr_matching() {
        let net: Cidr = "10.0.0.0/8".parse().unwrap();
        assert!(net.contains(ip("10.255.1.2")));
        assert!(!net.contains(ip("11.0.0.1")));
        assert!(net.contains(ip("::ffff:10.1.2.3")), "IPv4-mapped IPv6");
        let host: Cidr = "127.0.0.1".parse().unwrap();
        assert!(host.contains(ip("127.0.0.1")));
        assert!(!host.contains(ip("127.0.0.2")));
        let v6: Cidr = "fd00::/8".parse().unwrap();
        assert!(v6.contains(ip("fd12::1")));
        assert!(!v6.contains(ip("fe80::1")));
        let all: Cidr = "0.0.0.0/0".parse().unwrap();
        assert!(all.contains(ip("8.8.8.8")));
        for bad in ["10.0.0.0/33", "nope", "10.0.0.0/x", "::/129"] {
            assert!(bad.parse::<Cidr>().is_err(), "{bad}");
        }
    }

    #[test]
    fn networks_are_written_in_one_way() {
        for (written, means) in [
            ("10.0.0.0/8", "10.0.0.0/8"),
            ("203.0.113.7", "203.0.113.7/32"),
            ("2001:DB8:0::/48", "2001:db8::/48"),
            ("fc00::/7", "fc00::/7"),
            ("::1", "::1/128"),
        ] {
            let network = Cidr::of_somebody(written).unwrap();
            assert_eq!(network.to_string(), means);
            assert_eq!(means.parse::<Cidr>().unwrap(), network);
        }
        for (bad, why) in [
            ("0.0.0.0/0", "most of the internet"),
            ("::/0", "most of the internet"),
            ("128.0.0.0/1", "most of the internet"),
            ("10.1.2.3/8", "write 10.1.2.3 or 10.0.0.0/8"),
            ("2001:db8::1/64", "write 2001:db8::1 or 2001:db8::/64"),
            ("::ffff:10.0.0.0/104", "as an IPv4 network"),
            ("servers", "invalid IP address"),
            ("", "invalid IP address"),
        ] {
            let e = Cidr::of_somebody(bad).unwrap_err();
            assert!(e.contains(why), "{bad}: {e}");
        }
    }
}
