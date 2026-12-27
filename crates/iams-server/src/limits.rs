//! Per-client-IP rate limiting and trusted-proxy address resolution.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::str::FromStr;
use std::time::{Duration, Instant};

use axum::http::HeaderMap;
use iams_core::UserId;
use parking_lot::Mutex;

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
}

/// Unwrap IPv4-mapped IPv6 addresses (`::ffff:1.2.3.4`).
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    }
}

/// Work out the real client address.
///
/// `X-Forwarded-For` is honoured **only** when the TCP peer is a configured
/// trusted proxy. The header is read right to left, skipping trusted proxies;
/// the first address that is not one of them is the client. Anything a client
/// writes to the left of that cannot influence the result.
pub fn resolve_client_ip(peer: IpAddr, headers: &HeaderMap, trusted: &[Cidr]) -> IpAddr {
    let peer = canonical(peer);
    if !trusted.iter().any(|c| c.contains(peer)) {
        return peer;
    }
    let hops: Vec<&[u8]> = headers
        .get_all("x-forwarded-for")
        .iter()
        // Byte by byte: the client writes the beginning of the same line, and
        // that must not make the rest of it unreadable.
        .flat_map(|v| v.as_bytes().split(|b| *b == b','))
        .collect();
    for hop in hops.iter().rev() {
        let hop = std::str::from_utf8(hop).unwrap_or_default().trim();
        match hop.parse::<IpAddr>().map(canonical) {
            Ok(ip) if trusted.iter().any(|c| c.contains(ip)) => continue,
            Ok(ip) => return ip,
            // Malformed entry: stop trusting the chain here.
            Err(_) => return peer,
        }
    }
    peer
}

/// Whether requests from `peer` seem to be other people's, though it is not a
/// trusted proxy and `ip` is therefore nobody else. Only for addresses that
/// can't come from the internet, or anybody could claim to be a proxy.
pub fn is_unknown_proxy(ip: IpAddr, peer: IpAddr, headers: &HeaderMap) -> bool {
    let is_internal = match canonical(ip) {
        IpAddr::V4(ip) => ip.is_private() || ip.is_loopback() || ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_loopback() || ip.is_unique_local() || ip.is_unicast_link_local(),
    };
    is_internal && ip == canonical(peer) && headers.contains_key("x-forwarded-for")
}

/// Rate-limit key: the address itself for IPv4, the /64 for IPv6 (a single
/// host usually controls a whole /64, so per-address limits are trivial to
/// dodge).
pub(crate) fn bucket_key(ip: IpAddr) -> IpAddr {
    match canonical(ip) {
        IpAddr::V6(v6) => {
            let masked = u128::from(v6) & (u128::MAX << 64);
            IpAddr::V6(Ipv6Addr::from(masked))
        }
        v4 => v4,
    }
}

#[derive(Debug)]
struct Bucket {
    tokens: f64,
    last: Instant,
}

/// Changes an administrator may still make. Bounds the damage a hijacked
/// administrator account (or a runaway script) does before someone notices.
#[derive(Debug)]
pub struct ChangeBudget(RateLimiter);

impl ChangeBudget {
    /// `per_hour` changes at once, regained evenly over an hour.
    pub fn new(per_hour: u32) -> Self {
        let mut buckets = RateLimiter::new(1, per_hour);
        buckets.per_sec = f64::from(per_hour.max(1)) / 3600.0;
        Self(buckets)
    }

    /// Spend one change. On refusal, returns how long to wait.
    pub fn spend(&self, admin: UserId) -> Result<(), Duration> {
        // User IDs are random 128-bit numbers, as wide as an IPv6 address.
        let key = IpAddr::V6(Ipv6Addr::from(*admin.as_bytes()));
        self.0.take(key, Instant::now())
    }
}

/// Token-bucket rate limiter keyed by client network.
#[derive(Debug)]
pub struct RateLimiter {
    per_sec: f64,
    burst: f64,
    max_entries: usize,
    buckets: Mutex<HashMap<IpAddr, Bucket>>,
}

impl RateLimiter {
    /// `per_minute` sustained requests with bursts of up to `burst`.
    pub fn new(per_minute: u32, burst: u32) -> Self {
        Self {
            per_sec: f64::from(per_minute.max(1)) / 60.0,
            burst: f64::from(burst.max(1)),
            max_entries: 100_000,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Take one token for `ip`. On refusal, returns how long to wait.
    pub fn check(&self, ip: IpAddr) -> Result<(), Duration> {
        self.check_at(ip, Instant::now())
    }

    fn check_at(&self, ip: IpAddr, now: Instant) -> Result<(), Duration> {
        self.take(bucket_key(ip), now)
    }

    fn take(&self, key: IpAddr, now: Instant) -> Result<(), Duration> {
        let mut buckets = self.buckets.lock();
        if buckets.len() >= self.max_entries {
            // Forget clients whose bucket would be full again anyway.
            let full_after = Duration::from_secs_f64(self.burst / self.per_sec);
            buckets.retain(|_, b| now.saturating_duration_since(b.last) < full_after);
            if buckets.len() >= self.max_entries {
                buckets.clear();
            }
        }
        let b = buckets.entry(key).or_insert(Bucket {
            tokens: self.burst,
            last: now,
        });
        let elapsed = now.saturating_duration_since(b.last).as_secs_f64();
        b.tokens = (b.tokens + elapsed * self.per_sec).min(self.burst);
        b.last = now;
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            Ok(())
        } else {
            Err(Duration::from_secs_f64((1.0 - b.tokens) / self.per_sec))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn change_budgets_are_per_administrator() {
        let b = ChangeBudget::new(3);
        // Same first 64 bits: an IPv6 rate limit would lump them together.
        let mut id = [7; 16];
        let one = UserId::from_slice(&id).unwrap();
        id[15] = 8;
        let two = UserId::from_slice(&id).unwrap();
        for _ in 0..3 {
            assert!(b.spend(one).is_ok());
        }
        let wait = b.spend(one).unwrap_err();
        assert!(wait > Duration::from_secs(1190) && wait <= Duration::from_secs(1200));
        assert!(b.spend(two).is_ok());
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
    fn forwarded_for_is_only_trusted_from_trusted_proxies() {
        let trusted = vec!["10.0.0.0/8".parse().unwrap()];
        let mut h = HeaderMap::new();
        h.insert(
            "x-forwarded-for",
            HeaderValue::from_static("1.1.1.1, 203.0.113.9, 10.0.0.7"),
        );
        // Direct client: header ignored entirely.
        assert_eq!(
            resolve_client_ip(ip("198.51.100.1"), &h, &trusted),
            ip("198.51.100.1")
        );
        // Via our proxy chain: rightmost untrusted hop wins; the client-written
        // "1.1.1.1" on the left cannot spoof it.
        assert_eq!(
            resolve_client_ip(ip("10.0.0.1"), &h, &trusted),
            ip("203.0.113.9")
        );
        // Garbage in the chain: fall back to the proxy itself.
        h.insert(
            "x-forwarded-for",
            HeaderValue::from_static("203.0.113.9, not-an-ip"),
        );
        assert_eq!(
            resolve_client_ip(ip("10.0.0.1"), &h, &trusted),
            ip("10.0.0.1")
        );
        // What the client writes can be anything, on the same line or another.
        for before in [&b"\xe9, "[..], b"\x80\xff,", b"not-an-ip, ", b",,, ,"] {
            let line = [before, b"203.0.113.9"].concat();
            h.insert("x-forwarded-for", HeaderValue::from_bytes(&line).unwrap());
            let found = resolve_client_ip(ip("10.0.0.1"), &h, &trusted);
            assert_eq!(found, ip("203.0.113.9"), "{before:?}");
            h.insert("x-forwarded-for", HeaderValue::from_bytes(before).unwrap());
            h.append("x-forwarded-for", HeaderValue::from_static("203.0.113.9"));
            let found = resolve_client_ip(ip("10.0.0.1"), &h, &trusted);
            assert_eq!(found, ip("203.0.113.9"), "{before:?}");
        }
        // No header at all.
        assert_eq!(
            resolve_client_ip(ip("10.0.0.1"), &HeaderMap::new(), &trusted),
            ip("10.0.0.1")
        );
    }

    #[test]
    fn token_bucket_limits_and_refills() {
        let rl = RateLimiter::new(60, 3); // 1/s, burst 3
        let t0 = Instant::now();
        let a = ip("203.0.113.1");
        for _ in 0..3 {
            assert!(rl.check_at(a, t0).is_ok());
        }
        let wait = rl.check_at(a, t0).unwrap_err();
        assert!(wait <= Duration::from_secs(1) && wait > Duration::ZERO);
        // Other clients are unaffected.
        assert!(rl.check_at(ip("203.0.113.2"), t0).is_ok());
        // One second later one more request is allowed.
        assert!(rl.check_at(a, t0 + Duration::from_secs(1)).is_ok());
        assert!(rl.check_at(a, t0 + Duration::from_secs(1)).is_err());
    }

    #[test]
    fn ipv6_clients_are_limited_per_64() {
        let rl = RateLimiter::new(60, 1);
        let t0 = Instant::now();
        assert!(rl.check_at(ip("2001:db8:1:2::1"), t0).is_ok());
        assert!(
            rl.check_at(ip("2001:db8:1:2::ffff"), t0).is_err(),
            "same /64"
        );
        assert!(
            rl.check_at(ip("2001:db8:1:3::1"), t0).is_ok(),
            "different /64"
        );
    }

    #[test]
    fn memory_is_bounded() {
        let mut rl = RateLimiter::new(60, 1);
        rl.max_entries = 100;
        let t0 = Instant::now();
        for i in 0..1000u32 {
            let _ = rl.check_at(IpAddr::from(i.to_be_bytes()), t0);
        }
        assert!(rl.buckets.lock().len() <= 100);
    }
}
