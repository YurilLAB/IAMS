//! Per-client-IP rate limiting and trusted-proxy address resolution.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::time::{Duration, Instant};

use axum::http::HeaderMap;
pub use iams_core::network::Cidr;
use iams_core::network::canonical;
use parking_lot::Mutex;

/// Work out the real client address.
///
/// `X-Forwarded-For` is honoured **only** when the TCP peer is a configured
/// trusted proxy. The header is read right to left, skipping trusted proxies;
/// the first address that is not one of them is the client. Anything a client
/// writes to the left of that cannot influence the result.
pub fn resolve_client_ip(peer: IpAddr, headers: &HeaderMap, trusted: &[Cidr]) -> IpAddr {
    if !is_trusted(peer, trusted) {
        return canonical(peer);
    }
    let peer = canonical(peer);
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

/// Whether `peer` is a trusted proxy.
pub fn is_trusted(peer: IpAddr, trusted: &[Cidr]) -> bool {
    trusted.iter().any(|c| c.contains(peer))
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

/// Whoever has less than this part of the limit left.
const WORTH_TELLING: f64 = 0.75;

#[derive(Debug)]
struct Bucket {
    tokens: f64,
    last: Instant,
}

/// Token-bucket rate limiter keyed by client network.
#[derive(Debug)]
pub struct RateLimiter {
    per_sec: f64,
    burst: f64,
    max_entries: usize,
    buckets: Mutex<HashMap<IpAddr, Bucket>>,
    /// Requests that other instances haven't heard of, if there may be any.
    to_tell: Option<Mutex<HashMap<IpAddr, u32>>>,
}

impl RateLimiter {
    /// `per_minute` sustained requests with bursts of up to `burst`.
    pub fn new(per_minute: u32, burst: u32) -> Self {
        Self {
            per_sec: f64::from(per_minute.max(1)) / 60.0,
            burst: f64::from(burst.max(1)),
            max_entries: 100_000,
            buckets: Mutex::new(HashMap::new()),
            to_tell: None,
        }
    }

    /// Other instances count for the same limit.
    #[must_use]
    pub fn among_others(self) -> Self {
        Self {
            to_tell: Some(Mutex::default()),
            ..self
        }
    }

    /// How many requests other instances should hear of, from those addresses that
    /// have sent the most.
    pub fn to_tell(&self, most: usize) -> HashMap<IpAddr, u32> {
        let Some(to_tell) = &self.to_tell else {
            return HashMap::new();
        };
        let all = std::mem::take(&mut *to_tell.lock());
        if all.len() <= most {
            return all;
        }
        let mut all: Vec<_> = all.into_iter().collect();
        all.sort_unstable_by_key(|(_, requests)| std::cmp::Reverse(*requests));
        all.into_iter().take(most).collect()
    }

    /// Another instance has had so many requests from there.
    pub fn hear(&self, requests: HashMap<IpAddr, u32>) {
        self.hear_at(requests, Instant::now());
    }

    fn hear_at(&self, requests: HashMap<IpAddr, u32>, now: Instant) {
        let mut buckets = self.buckets.lock();
        for (key, requests) in requests {
            let bucket = self.bucket(&mut buckets, key, now);
            bucket.tokens = (bucket.tokens - f64::from(requests)).max(0.0);
        }
    }

    /// Take one token for `ip`. On refusal, returns how long to wait.
    pub fn check(&self, ip: IpAddr) -> Result<(), Duration> {
        self.check_at(ip, Instant::now())
    }

    fn check_at(&self, ip: IpAddr, now: Instant) -> Result<(), Duration> {
        self.take(bucket_key(ip), now)
    }

    /// With what it holds now.
    fn bucket<'a>(
        &self,
        buckets: &'a mut HashMap<IpAddr, Bucket>,
        key: IpAddr,
        now: Instant,
    ) -> &'a mut Bucket {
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
        b
    }

    fn take(&self, key: IpAddr, now: Instant) -> Result<(), Duration> {
        let mut buckets = self.buckets.lock();
        let b = self.bucket(&mut buckets, key, now);
        if b.tokens < 1.0 {
            return Err(Duration::from_secs_f64((1.0 - b.tokens) / self.per_sec));
        }
        b.tokens -= 1.0;
        // Most people are far from it, and nobody has to hear of them.
        if let Some(to_tell) = &self.to_tell
            && b.tokens < self.burst * WORTH_TELLING
        {
            let to_tell = &mut *to_tell.lock();
            if to_tell.len() < self.max_entries {
                *to_tell.entry(key).or_default() += 1;
            }
        }
        Ok(())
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
    fn instances_count_together() {
        let limiter = || RateLimiter::new(60, 20).among_others();
        let (one, two, t0) = (limiter(), limiter(), Instant::now());
        let (busy, quiet) = (ip("203.0.113.1"), ip("203.0.113.2"));
        let ask = |of: &RateLimiter, ip, times| {
            let allowed = (0..times).filter(|_| of.check_at(ip, t0).is_ok());
            allowed.count()
        };
        // Whoever is far from it is nobody's business.
        assert_eq!((ask(&one, busy, 12), ask(&one, quiet, 5)), (12, 5));
        let told = one.to_tell(500);
        assert_eq!(told, HashMap::from([(busy, 7)]));
        assert!(one.to_tell(500).is_empty(), "told once");
        two.hear_at(told, t0);
        assert_eq!((ask(&two, busy, 30), ask(&two, quiet, 30)), (13, 20));

        // Those who send the most come first, and nobody has to wait for longer
        // than after a refusal here.
        assert_eq!(two.to_tell(1), HashMap::from([(quiet, 15)]));
        one.hear_at(HashMap::from([(busy, 1000)]), t0);
        assert_eq!(ask(&one, busy, 1), 0);
        assert!(one.check_at(busy, t0 + Duration::from_secs(1)).is_ok());

        // Alone, there is nobody to tell.
        let alone = RateLimiter::new(60, 20);
        ask(&alone, busy, 20);
        assert!(alone.to_tell(500).is_empty());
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
